#![allow(dead_code, clippy::too_many_arguments, clippy::type_complexity, clippy::enum_variant_names, clippy::needless_return, clippy::manual_div_ceil, clippy::collapsible_if, clippy::useless_vec, clippy::redundant_clone, clippy::manual_clamp, clippy::unnecessary_map_or, clippy::manual_is_multiple_of, clippy::assertions_on_constants, clippy::needless_borrow, clippy::while_let_loop, clippy::bool_comparison, clippy::manual_ok_err, clippy::let_and_return, clippy::needless_lifetimes, clippy::comparison_chain, clippy::ptr_arg, clippy::string_slice, clippy::useless_conversion, clippy::vec_init_then_push, clippy::len_zero)]

//! Module `session_revoke_registry` — multi-session precise revoke registry.
//!
//! Thread-safe registry of locally active sessions that can be halted by
//! precise selectors (device / group / single session / identity) instead of
//! conservatively halting every local session. Each registration owns a
//! sticky `Arc<AtomicBool>` halt flag; revocation only ever sets it to
//! `true` and never clears it. A RAII guard unregisters its own entry on
//! drop, protected against the ABA problem by a per-registration ticket.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SessionRegistration {
    pub session_id: [u8; 16],
    /// 独立设备会话填 Some(device_id)；组会话也可填会话关联的 device 或 None。
    pub device_id: Option<u16>,
    pub identity_generation: u64,
    /// 组会话填 Some(group_id_bytes)，独立设备会话填 None。
    pub group_id: Option<[u8; 16]>,
    pub group_generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum RevokeSelector {
    Device { device_id: u16, generation: u64 },
    Group { group_id: [u8; 16], generation: u64 },
    Session([u8; 16]),
    Identity { device_id: u16, generation: u64 },
}

/// Handle to a session's sticky halt flag. Cloning shares the same flag:
/// once set to `true` by revocation it never goes back to `false`.
#[derive(Clone, Debug)]
pub struct RevokeHandle {
    pub halt: Arc<AtomicBool>,
    pub session_id: [u8; 16],
}

struct Entry {
    reg: SessionRegistration,
    halt: Arc<AtomicBool>,
    ticket: u64,
}

/// Pure matching predicate — the heart of the precise-revoke semantics.
///
/// - `Device` / `Identity`: `device_id == Some(id) && identity_generation
///   == generation`. A pure group session (`device_id: None`) never matches,
///   and neither does a session whose `group_id` merely shares numeric
///   bytes with the device id — the fields are compared in their own lanes.
/// - `Group`: `group_id == Some(id) && group_generation == generation`.
///   Standalone-device sessions (`group_id: None`) and other groups never
///   match.
/// - `Session`: exact `session_id` equality.
fn matches(reg: &SessionRegistration, selector: &RevokeSelector) -> bool {
    match selector {
        RevokeSelector::Device {
            device_id,
            generation,
        }
        | RevokeSelector::Identity {
            device_id,
            generation,
        } => reg.device_id == Some(*device_id) && reg.identity_generation == *generation,
        RevokeSelector::Group {
            group_id,
            generation,
        } => reg.group_id == Some(*group_id) && reg.group_generation == *generation,
        RevokeSelector::Session(sid) => reg.session_id == *sid,
    }
}

/// Thread-safe registry of active sessions. Cloneable via `Arc` sharing:
/// clones share the same underlying map and ticket counter.
pub struct SessionRevokeRegistry {
    inner: Arc<Mutex<BTreeMap<[u8; 16], Entry>>>,
    /// Monotonically increasing ticket source; starts at 1, never issues 0
    /// (0 is skipped on wrap) so a ticket of 0 can never alias a real entry.
    /// `Arc`-shared so clones allocate from the same sequence.
    next_ticket: Arc<AtomicU64>,
}

impl Clone for SessionRevokeRegistry {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            next_ticket: Arc::clone(&self.next_ticket),
        }
    }
}

impl std::fmt::Debug for SessionRevokeRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionRevokeRegistry")
            .field("active", &self.active_count())
            .finish_non_exhaustive()
    }
}

impl Default for SessionRevokeRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionRevokeRegistry {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(BTreeMap::new())),
            next_ticket: Arc::new(AtomicU64::new(1)),
        }
    }

    fn alloc_ticket(&self) -> u64 {
        loop {
            let ticket = self.next_ticket.fetch_add(1, Ordering::SeqCst);
            if ticket != 0 {
                return ticket;
            }
            // Wrapped through 0: keep allocating until a non-zero ticket.
        }
    }

    /// 注册会话并返回其 halt 原子开关句柄和自动注销 RAII guard（guard drop 自动移除注册表项）。
    /// 重复注册相同 session_id 返回 Err。
    pub fn register(
        &self,
        reg: SessionRegistration,
    ) -> Result<(RevokeHandle, SessionRegistrationGuard), String> {
        let session_id = reg.session_id;
        let mut map = self
            .inner
            .lock()
            .map_err(|_| "session revoke registry lock poisoned".to_owned())?;
        if map.contains_key(&session_id) {
            return Err(format!(
                "session already registered: {}",
                hex_bytes(&session_id)
            ));
        }
        let ticket = self.alloc_ticket();
        let halt = Arc::new(AtomicBool::new(false));
        let handle = RevokeHandle {
            halt: Arc::clone(&halt),
            session_id,
        };
        map.insert(
            session_id,
            Entry {
                reg,
                halt,
                ticket,
            },
        );
        let guard = SessionRegistrationGuard {
            inner: Arc::clone(&self.inner),
            session_id,
            ticket,
        };
        Ok((handle, guard))
    }

    /// 对匹配 selector 的所有会话原子置 halt = true，返回被置位的会话数量。
    /// 注意绝不调用任何外部闭包或阻塞 I/O，只持内部短锁遍历置原子值；锁中毒时返回 Err 不假报成功。
    ///
    /// Idempotent: a session whose halt is already `true` is not counted
    /// again, so a second identical revoke returns `0` while the halt flag
    /// stays sticky-`true`.
    pub fn revoke_matching(&self, selector: &RevokeSelector) -> Result<usize, String> {
        let map = self
            .inner
            .lock()
            .map_err(|_| "session revoke registry lock poisoned".to_owned())?;
        let mut newly_halted = 0usize;
        for entry in map.values() {
            if matches(&entry.reg, selector)
                && !entry.halt.swap(true, Ordering::AcqRel)
            {
                newly_halted += 1;
            }
        }
        Ok(newly_halted)
    }

    /// 当前活跃注册数（只读快速检查）。
    pub fn active_count(&self) -> usize {
        match self.inner.lock() {
            Ok(map) => map.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    /// 查询指定 selector 当前匹配多少活跃会话（不做修改）。
    /// Counts every registered match regardless of halt state until its
    /// guard unregisters it; never modifies any halt flag.
    pub fn count_matching(&self, selector: &RevokeSelector) -> Result<usize, String> {
        let map = self
            .inner
            .lock()
            .map_err(|_| "session revoke registry lock poisoned".to_owned())?;
        Ok(map
            .values()
            .filter(|entry| matches(&entry.reg, selector))
            .count())
    }

    /// Test-only forced removal, simulating an external/manual cleanup that
    /// removes an entry while its guard is still alive (ABA setup).
    #[cfg(test)]
    fn unregister_for_test(&self, session_id: &[u8; 16]) -> bool {
        match self.inner.lock() {
            Ok(mut map) => map.remove(session_id).is_some(),
            Err(poisoned) => poisoned.into_inner().remove(session_id).is_some(),
        }
    }
}

fn hex_bytes(bytes: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// RAII guard: on drop, removes exactly its own registration.
///
/// ABA protection: the guard carries the unique `ticket` issued at
/// registration. On drop it only deletes the map entry for its
/// `session_id` when that entry's ticket still equals its own — so if the
/// entry was already removed and the same `session_id` was re-registered
/// to a new session, the stale guard cannot delete the new registration.
pub struct SessionRegistrationGuard {
    inner: Arc<Mutex<BTreeMap<[u8; 16], Entry>>>,
    session_id: [u8; 16],
    ticket: u64,
}

impl std::fmt::Debug for SessionRegistrationGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionRegistrationGuard")
            .field("session_id", &hex_bytes(&self.session_id))
            .field("ticket", &self.ticket)
            .finish_non_exhaustive()
    }
}

impl SessionRegistrationGuard {
    pub fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    pub fn ticket(&self) -> u64 {
        self.ticket
    }
}

impl Drop for SessionRegistrationGuard {
    fn drop(&mut self) {
        // Best-effort cleanup; must never panic (a panic in drop during
        // unwinding would abort). Even on a poisoned lock, recover the
        // inner map to avoid leaking the entry.
        let mut map = match self.inner.lock() {
            Ok(map) => map,
            Err(poisoned) => poisoned.into_inner(),
        };
        let is_own_ticket = map
            .get(&self.session_id)
            .is_some_and(|entry| entry.ticket == self.ticket);
        if is_own_ticket {
            map.remove(&self.session_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(n: u8) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = n;
        b[15] = n.wrapping_mul(7).wrapping_add(1);
        b
    }

    fn gid(n: u8) -> [u8; 16] {
        let mut b = [0xa0u8; 16];
        b[0] = n;
        b
    }

    /// Standalone device session: device Some(d), identity gen, no group.
    fn device_reg(id: u8, device_id: u16, generation: u64) -> SessionRegistration {
        SessionRegistration {
            session_id: sid(id),
            device_id: Some(device_id),
            identity_generation: generation,
            group_id: None,
            group_generation: 0,
        }
    }

    /// Group session: group Some(g), group gen, device optionally linked.
    fn group_reg(
        id: u8,
        group: [u8; 16],
        group_gen: u64,
        device_id: Option<u16>,
        identity_gen: u64,
    ) -> SessionRegistration {
        SessionRegistration {
            session_id: sid(id),
            device_id,
            identity_generation: identity_gen,
            group_id: Some(group),
            group_generation: group_gen,
        }
    }

    #[test]
    fn device_selector_hits_only_matching_device_and_generation() {
        let reg = SessionRevokeRegistry::new();
        let (h_target, _g1) = reg.register(device_reg(1, 7, 3)).unwrap();
        let (h_wrong_gen, _g2) = reg.register(device_reg(2, 7, 4)).unwrap();
        let (h_wrong_dev, _g3) = reg.register(device_reg(3, 8, 3)).unwrap();

        let n = reg
            .revoke_matching(&RevokeSelector::Device {
                device_id: 7,
                generation: 3,
            })
            .unwrap();
        assert_eq!(n, 1);
        assert!(h_target.halt.load(Ordering::SeqCst));
        assert!(!h_wrong_gen.halt.load(Ordering::SeqCst));
        assert!(!h_wrong_dev.halt.load(Ordering::SeqCst));
    }

    #[test]
    fn group_selector_hits_only_target_group() {
        let reg = SessionRevokeRegistry::new();
        let (h_g1, _g1) = reg
            .register(group_reg(1, gid(1), 1, None, 0))
            .unwrap();
        let (h_g2, _g2) = reg
            .register(group_reg(2, gid(2), 1, None, 0))
            .unwrap();
        let (h_dev, _g3) = reg.register(device_reg(3, 7, 3)).unwrap();

        let n = reg
            .revoke_matching(&RevokeSelector::Group {
                group_id: gid(1),
                generation: 1,
            })
            .unwrap();
        assert_eq!(n, 1);
        assert!(h_g1.halt.load(Ordering::SeqCst));
        assert!(!h_g2.halt.load(Ordering::SeqCst));
        assert!(!h_dev.halt.load(Ordering::SeqCst), "standalone device must not be hit by group revoke");
    }

    #[test]
    fn session_selector_hits_exactly_one() {
        let reg = SessionRevokeRegistry::new();
        let (h1, _g1) = reg.register(device_reg(1, 7, 3)).unwrap();
        let (h2, _g2) = reg.register(device_reg(2, 7, 3)).unwrap();
        let (h3, _g3) = reg
            .register(group_reg(3, gid(1), 1, Some(7), 3))
            .unwrap();

        let n = reg.revoke_matching(&RevokeSelector::Session(sid(2))).unwrap();
        assert_eq!(n, 1);
        assert!(!h1.halt.load(Ordering::SeqCst));
        assert!(h2.halt.load(Ordering::SeqCst));
        assert!(!h3.halt.load(Ordering::SeqCst));
    }

    #[test]
    fn identity_selector_hits_all_sessions_of_device() {
        let reg = SessionRevokeRegistry::new();
        // Same device+identity-gen: one standalone, one group-linked.
        let (h_standalone, _g1) = reg.register(device_reg(1, 9, 2)).unwrap();
        let (h_group_linked, _g2) = reg
            .register(group_reg(2, gid(5), 1, Some(9), 2))
            .unwrap();
        let (h_other_device, _g3) = reg.register(device_reg(3, 10, 2)).unwrap();
        let (h_other_gen, _g4) = reg.register(device_reg(4, 9, 3)).unwrap();

        let n = reg
            .revoke_matching(&RevokeSelector::Identity {
                device_id: 9,
                generation: 2,
            })
            .unwrap();
        assert_eq!(n, 2);
        assert!(h_standalone.halt.load(Ordering::SeqCst));
        assert!(h_group_linked.halt.load(Ordering::SeqCst));
        assert!(!h_other_device.halt.load(Ordering::SeqCst));
        assert!(!h_other_gen.halt.load(Ordering::SeqCst));
    }

    #[test]
    fn group_generation_distinguishes_same_group_id() {
        let reg = SessionRevokeRegistry::new();
        let (h_gen1, _g1) = reg
            .register(group_reg(1, gid(1), 1, None, 0))
            .unwrap();
        let (h_gen2, _g2) = reg
            .register(group_reg(2, gid(1), 2, None, 0))
            .unwrap();

        let n = reg
            .revoke_matching(&RevokeSelector::Group {
                group_id: gid(1),
                generation: 2,
            })
            .unwrap();
        assert_eq!(n, 1);
        assert!(!h_gen1.halt.load(Ordering::SeqCst));
        assert!(h_gen2.halt.load(Ordering::SeqCst));
    }

    #[test]
    fn device_selector_never_matches_none_device_or_group_coincidence() {
        let reg = SessionRevokeRegistry::new();
        // Pure group session: device_id None. Its group_id deliberately
        // starts with bytes that encode device 7 (0x00, 0x07) to trap
        // implementations mixing up the lanes.
        let mut trap_group = [0u8; 16];
        trap_group[1] = 7;
        let (h_pure_group, _g1) = reg
            .register(group_reg(1, trap_group, 1, None, 3))
            .unwrap();
        // Group session linked to a *different* device.
        let (h_other_dev, _g2) = reg
            .register(group_reg(2, gid(9), 1, Some(8), 3))
            .unwrap();

        let n = reg
            .revoke_matching(&RevokeSelector::Device {
                device_id: 7,
                generation: 3,
            })
            .unwrap();
        assert_eq!(n, 0);
        assert!(!h_pure_group.halt.load(Ordering::SeqCst));
        assert!(!h_other_dev.halt.load(Ordering::SeqCst));
    }

    #[test]
    fn guard_drop_unregisters_without_halting() {
        let reg = SessionRevokeRegistry::new();
        let (handle, guard) = reg.register(device_reg(1, 7, 3)).unwrap();
        assert_eq!(reg.active_count(), 1);
        drop(guard);
        assert_eq!(reg.active_count(), 0);
        assert!(!handle.halt.load(Ordering::SeqCst), "guard drop must not halt");
        // Already unregistered: nothing left to revoke.
        assert_eq!(
            reg.revoke_matching(&RevokeSelector::Session(sid(1)))
                .unwrap(),
            0
        );
    }

    #[test]
    fn revoke_is_sticky_and_idempotent() {
        let reg = SessionRevokeRegistry::new();
        let (handle, _guard) = reg.register(device_reg(1, 7, 3)).unwrap();
        let sel = RevokeSelector::Device {
            device_id: 7,
            generation: 3,
        };
        assert_eq!(reg.revoke_matching(&sel).unwrap(), 1);
        assert!(handle.halt.load(Ordering::SeqCst));
        // Guard still alive: halt stays true; second revoke counts 0.
        assert_eq!(reg.revoke_matching(&sel).unwrap(), 0);
        assert!(handle.halt.load(Ordering::SeqCst), "halt must be sticky");
        assert_eq!(reg.active_count(), 1, "revoke must not unregister");
    }

    #[test]
    fn aba_old_guard_does_not_delete_reregistered_session() {
        let reg = SessionRevokeRegistry::new();
        let (handle_a, guard_a) = reg.register(device_reg(1, 7, 3)).unwrap();
        let ticket_a = guard_a.ticket();
        assert!(reg.unregister_for_test(&sid(1)));
        assert_eq!(reg.active_count(), 0);

        // Same session_id re-registered: must receive a fresh ticket.
        let (handle_b, guard_b) = reg.register(device_reg(1, 7, 3)).unwrap();
        assert_ne!(guard_a.ticket(), guard_b.ticket());
        assert_ne!(ticket_a, guard_b.ticket());
        assert_eq!(reg.active_count(), 1);

        // Stale guard A finally drops: must NOT delete B's registration.
        drop(guard_a);
        assert_eq!(reg.active_count(), 1, "ABA: old guard deleted new entry");
        assert!(!handle_b.halt.load(Ordering::SeqCst));
        assert!(!handle_a.halt.load(Ordering::SeqCst));

        // B is still fully functional and revocable.
        assert_eq!(
            reg.revoke_matching(&RevokeSelector::Session(sid(1)))
                .unwrap(),
            1
        );
        assert!(handle_b.halt.load(Ordering::SeqCst));

        drop(guard_b);
        assert_eq!(reg.active_count(), 0);
    }

    #[test]
    fn count_matching_does_not_mutate() {
        let reg = SessionRevokeRegistry::new();
        let (h1, _g1) = reg.register(device_reg(1, 7, 3)).unwrap();
        let (h2, _g2) = reg.register(device_reg(2, 7, 3)).unwrap();
        let (_h3, _g3) = reg.register(device_reg(3, 8, 3)).unwrap();

        let sel = RevokeSelector::Device {
            device_id: 7,
            generation: 3,
        };
        assert_eq!(reg.count_matching(&sel).unwrap(), 2);
        assert_eq!(
            reg.count_matching(&RevokeSelector::Group {
                group_id: gid(1),
                generation: 1
            })
            .unwrap(),
            0
        );
        assert!(!h1.halt.load(Ordering::SeqCst));
        assert!(!h2.halt.load(Ordering::SeqCst));
        assert_eq!(reg.active_count(), 3);
    }

    #[test]
    fn duplicate_registration_is_rejected() {
        let reg = SessionRevokeRegistry::new();
        let (_h1, _g1) = reg.register(device_reg(1, 7, 3)).unwrap();
        let dup = reg.register(device_reg(1, 9, 9));
        assert!(dup.is_err());
        assert_eq!(reg.active_count(), 1);
    }

    #[test]
    fn concurrent_register_revoke_drop_no_leak() {
        let reg = Arc::new(SessionRevokeRegistry::new());
        let mut join_handles = Vec::new();
        for tid in 0..8u8 {
            let reg = Arc::clone(&reg);
            join_handles.push(std::thread::spawn(move || {
                for i in 0..100u32 {
                    // Unique session id per (thread, iteration).
                    let mut session_id = [0u8; 16];
                    session_id[0] = tid;
                    session_id[1..5].copy_from_slice(&i.to_be_bytes());
                    session_id[15] = tid.wrapping_mul(31).wrapping_add(i as u8);
                    let registration = SessionRegistration {
                        session_id,
                        device_id: Some(tid as u16),
                        identity_generation: 1,
                        group_id: Some(gid(tid)),
                        group_generation: 1,
                    };
                    let (handle, guard) = reg
                        .register(registration)
                        .expect("unique session_id must register");
                    // Rotate selectors across iterations to hit all paths.
                    match i % 4 {
                        0 => {
                            let n = reg
                                .revoke_matching(&RevokeSelector::Session(session_id))
                                .unwrap();
                            assert_eq!(n, 1);
                        }
                        1 => {
                            let n = reg
                                .revoke_matching(&RevokeSelector::Device {
                                    device_id: tid as u16,
                                    generation: 1,
                                })
                                .unwrap();
                            assert!(n >= 1, "own session must be halted by device selector");
                        }
                        2 => {
                            let n = reg
                                .revoke_matching(&RevokeSelector::Group {
                                    group_id: gid(tid),
                                    generation: 1,
                                })
                                .unwrap();
                            assert!(n >= 1, "own session must be halted by group selector");
                        }
                        _ => {
                            let n = reg
                                .revoke_matching(&RevokeSelector::Identity {
                                    device_id: tid as u16,
                                    generation: 1,
                                })
                                .unwrap();
                            assert!(n >= 1, "own session must be halted by identity selector");
                        }
                    }
                    assert!(handle.halt.load(Ordering::SeqCst));
                    drop(guard);
                }
            }));
        }
        for h in join_handles {
            h.join().expect("worker thread panicked");
        }
        assert_eq!(reg.active_count(), 0, "no residue/leak after concurrent churn");
    }
}