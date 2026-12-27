//! Multi-Core address-pool isolation and cross-Core routing decisions.
//!
//! Pure logic only (std): validates that per-Core IPv4 pools never overlap,
//! validates cross-Core authorised prefixes, and answers a routing decision
//! for a destination IP with longest-prefix-match (LPM) semantics.
//!
//! Invariants enforced before networking ever starts:
//! * `core_id` is in `1..=16` and unique across assignments.
//! * No two distinct Core pools overlap as CIDR intervals — including the
//!   case where the strings differ but the intervals intersect, e.g.
//!   `10.20.1.0/24` vs `10.20.1.128/25`.
//! * Pool bases are aligned network addresses, `prefix_len` in `8..=30`,
//!   and home device ranges are non-empty, within `2..=251`, and disjoint.
//! * A [`CrossCoreDomainMap`] rejects `/0` defaults, prefixes overlapping
//!   the local pool, and equal-length prefixes claimed by different peer
//!   Cores (which would make LPM ambiguous) at construction time.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::ops::RangeInclusive;

/// One Core's dedicated IPv4 pool and its home-device ID range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorePoolAssignment {
    pub core_id: u8,
    pub pool_base: Ipv4Addr,
    pub prefix_len: u8,
    pub home_device_range: RangeInclusive<u16>,
}

/// One peer Core and the prefixes this Core is authorised to forward to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossCoreRoute {
    pub peer_core_id: u8,
    pub allowed_prefixes: Vec<(Ipv4Addr, u8)>,
}

/// Routing outcome for a packet whose destination falls outside (or inside)
/// the local pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossCoreDecision {
    LocalDelivery,
    ForwardToCore {
        peer_core_id: u8,
        matched_prefix_len: u8,
    },
    DropUnrouted,
}

/// Local pool plus all authorised cross-Core routes.
///
/// Construction (via [`CrossCoreDomainMap::new`] /
/// [`CrossCoreDomainMap::from_hash_map`]) guarantees:
/// * peer `core_id`s are unique, in `1..=16`, and differ from the local Core;
/// * no allowed prefix is `/0`, unaligned, or overlaps the local pool;
/// * no two different peer Cores claim the same `(network, prefix_len)`,
///   so LPM can never tie between different Cores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossCoreDomainMap {
    local: CorePoolAssignment,
    routes: HashMap<u8, CrossCoreRoute>,
    /// When true, an allowed prefix may strictly contain the local pool
    /// (LocalDelivery still wins in `route_decision`). Only a supernet of
    /// the local pool is permitted under this exemption — partial overlap
    /// remains an error.
    allow_local_overlap: bool,
}

/// Netmask for `prefix_len` (0 → `0.0.0.0`, 32 → `255.255.255.255`).
pub fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - u32::from(prefix_len))
    }
}

/// Network address of `addr/prefix_len`.
pub fn ipv4_network(addr: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(addr) & ipv4_mask(prefix_len))
}

/// Inclusive `[network, broadcast]` interval of `addr/prefix_len`.
pub fn cidr_interval(addr: Ipv4Addr, prefix_len: u8) -> (u32, u32) {
    let mask = ipv4_mask(prefix_len);
    let network = u32::from(addr) & mask;
    (network, network | !mask)
}

/// Whether `dst` lies inside `network_addr/prefix_len`.
pub fn cidr_contains(network_addr: Ipv4Addr, prefix_len: u8, dst: Ipv4Addr) -> bool {
    u32::from(dst) & ipv4_mask(prefix_len) == u32::from(network_addr) & ipv4_mask(prefix_len)
}

/// Whether two CIDR intervals intersect (containment counts as overlap).
pub fn cidr_overlaps(
    a_addr: Ipv4Addr,
    a_prefix_len: u8,
    b_addr: Ipv4Addr,
    b_prefix_len: u8,
) -> bool {
    let (a_start, a_end) = cidr_interval(a_addr, a_prefix_len);
    let (b_start, b_end) = cidr_interval(b_addr, b_prefix_len);
    a_start <= b_end && b_start <= a_end
}

/// Validate a single pool assignment (all checks except cross-assignment ones).
fn validate_single(a: &CorePoolAssignment) -> Result<(), String> {
    if !(1..=16).contains(&a.core_id) {
        return Err(format!(
            "core_id {} out of range 1..=16",
            a.core_id
        ));
    }
    if !(8..=30).contains(&a.prefix_len) {
        return Err(format!(
            "core {}: prefix_len {} out of range 8..=30",
            a.core_id, a.prefix_len
        ));
    }
    // pool_base must be the aligned network address (host bits zero).
    if u32::from(a.pool_base) & !ipv4_mask(a.prefix_len) != 0 {
        return Err(format!(
            "core {}: pool_base {} is not aligned to /{} network address",
            a.core_id, a.pool_base, a.prefix_len
        ));
    }
    // Usable host addresses (excluding network + broadcast) must be non-zero.
    let host_bits = 32 - u32::from(a.prefix_len);
    let total: u64 = 1u64 << host_bits;
    if total < 3 {
        return Err(format!(
            "core {}: pool {}/{} has no usable addresses",
            a.core_id, a.pool_base, a.prefix_len
        ));
    }
    let start = *a.home_device_range.start();
    let end = *a.home_device_range.end();
    if start > end {
        return Err(format!(
            "core {}: home_device_range {start}..={end} is empty",
            a.core_id
        ));
    }
    if start < 2 || end > 251 {
        return Err(format!(
            "core {}: home_device_range {start}..={end} must lie within 2..=251",
            a.core_id
        ));
    }
    Ok(())
}

/// Validate a whole set of per-Core pool assignments.
///
/// Rejects: out-of-range or duplicate `core_id`s, `prefix_len` outside
/// `8..=30`, unaligned `pool_base`s, empty pools, home ranges outside
/// `2..=251` or overlapping between Cores, and any pair of pools whose
/// CIDR intervals intersect.
pub fn validate_pool_assignments(list: &[CorePoolAssignment]) -> Result<(), String> {
    for a in list {
        validate_single(a)?;
    }
    for i in 0..list.len() {
        for j in (i + 1)..list.len() {
            let (a, b) = (&list[i], &list[j]);
            if a.core_id == b.core_id {
                return Err(format!("duplicate core_id {}", a.core_id));
            }
            if cidr_overlaps(a.pool_base, a.prefix_len, b.pool_base, b.prefix_len) {
                return Err(format!(
                    "core {} pool {}/{} overlaps core {} pool {}/{}",
                    a.core_id, a.pool_base, a.prefix_len, b.core_id, b.pool_base,
                    b.prefix_len
                ));
            }
            if *a.home_device_range.start() <= *b.home_device_range.end()
                && *b.home_device_range.start() <= *a.home_device_range.end()
            {
                return Err(format!(
                    "core {} home_device_range {:?} overlaps core {} home_device_range {:?}",
                    a.core_id, a.home_device_range, b.core_id, b.home_device_range
                ));
            }
        }
    }
    Ok(())
}

/// Standard home-device range for `core_id`.
///
/// Mapping rule: Core `n` (1..=15) owns
/// `((n-1)*16 + 2) ..= ((n-1)*16 + 15)` — 14 slots per Core, pairwise
/// disjoint. Core 16 would exceed the `2..=251` bound with that formula
/// (242..=255), so it is capped at `242..=251` (10 slots), which is still
/// disjoint from every other Core's range.
pub fn home_device_range_for_core(core_id: u8) -> Result<RangeInclusive<u16>, String> {
    if !(1..=16).contains(&core_id) {
        return Err(format!("core_id {core_id} out of range 1..=16"));
    }
    let base = u32::from(core_id - 1) * 16;
    let start = (base + 2) as u16;
    let end = if core_id == 16 {
        251
    } else {
        (base + 15) as u16
    };
    Ok(start..=end)
}

/// Parse the first IPv4 CIDR of `[addressing].pool` from Core TOML text and
/// build that Core's [`CorePoolAssignment`] with its standard home range.
///
/// The `pool` array may hold several string entries; the first *valid*
/// IPv4 CIDR entry wins. Fails if `core_id` is out of range, the
/// `[addressing]` section / `pool` key is absent, or no entry is a valid
/// IPv4 CIDR that passes pool validation. Pure std parsing (no TOML dep):
/// it locates the `[addressing]` section, then the `pool = [...]` array,
/// then the quoted strings inside it.
pub fn parse_pool_from_toml(toml_text: &str, core_id: u8) -> Result<CorePoolAssignment, String> {
    let home_device_range = home_device_range_for_core(core_id)?;
    let mut in_addressing = false;
    let mut pool_array: Option<String> = None;
    for raw_line in toml_text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            in_addressing = line == "[addressing]";
            continue;
        }
        if !in_addressing || pool_array.is_some() {
            continue;
        }
        if let Some(eq) = line.find('=')
            && line[..eq].trim() == "pool"
        {
            pool_array = Some(line[eq + 1..].trim().to_string());
        }
    }
    let array_text = pool_array.ok_or_else(|| {
        "no [addressing].pool found in TOML".to_string()
    })?;
    if !array_text.starts_with('[') {
        return Err(format!("addressing.pool is not an array: {array_text}"));
    }
    // Extract quoted string entries from the array.
    let mut entries: Vec<String> = Vec::new();
    let mut rest = array_text.as_str();
    while let Some(open) = rest.find('"') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('"') else {
            return Err("unterminated string in addressing.pool".to_string());
        };
        entries.push(after_open[..close].to_string());
        rest = &after_open[close + 1..];
    }
    if entries.is_empty() {
        return Err("addressing.pool array is empty".to_string());
    }
    let mut last_err = String::new();
    for entry in &entries {
        match parse_ipv4_cidr(entry) {
            Ok((addr, prefix_len)) => {
                let assignment = CorePoolAssignment {
                    core_id,
                    pool_base: addr,
                    prefix_len,
                    home_device_range: home_device_range.clone(),
                };
                validate_single(&assignment)?;
                return Ok(assignment);
            }
            Err(e) => last_err = e,
        }
    }
    Err(format!(
        "no valid IPv4 CIDR in addressing.pool: {last_err}"
    ))
}

/// Parse `"a.b.c.d/n"` into `(addr, prefix_len)`; rejects malformed input.
fn parse_ipv4_cidr(text: &str) -> Result<(Ipv4Addr, u8), String> {
    let (addr_text, len_text) = text
        .split_once('/')
        .ok_or_else(|| format!("not a CIDR: {text:?}"))?;
    let addr: Ipv4Addr = addr_text
        .trim()
        .parse()
        .map_err(|_| format!("invalid IPv4 address in CIDR: {text:?}"))?;
    let prefix_len: u8 = len_text
        .trim()
        .parse()
        .map_err(|_| format!("invalid prefix length in CIDR: {text:?}"))?;
    Ok((addr, prefix_len))
}

impl CrossCoreDomainMap {
    /// Build and validate a domain map from a local assignment and routes.
    ///
    /// Rejects duplicate peer ids, peer id == local id, peer ids outside
    /// `1..=16`, `/0` or otherwise invalid/un-aligned prefixes, prefixes
    /// overlapping the local pool, and equal `(network, prefix_len)`
    /// prefixes claimed by two different peers (ambiguous LPM).
    pub fn new(
        local: CorePoolAssignment,
        routes: Vec<CrossCoreRoute>,
    ) -> Result<Self, String> {
        Self::build(local, routes, false)
    }

    /// Like [`CrossCoreDomainMap::new`], but permits an allowed prefix that
    /// strictly contains the local pool as a supernet (e.g. a peer's broad
    /// `/16` covering the local `/24`). [`CrossCoreDecision::LocalDelivery`]
    /// still takes precedence for destinations inside the local pool, and
    /// partial overlaps remain errors. All other checks are identical.
    pub fn new_with_local_overlap_allowed(
        local: CorePoolAssignment,
        routes: Vec<CrossCoreRoute>,
    ) -> Result<Self, String> {
        Self::build(local, routes, true)
    }

    fn build(
        local: CorePoolAssignment,
        routes: Vec<CrossCoreRoute>,
        allow_local_overlap: bool,
    ) -> Result<Self, String> {
        validate_single(&local)?;
        let mut map: HashMap<u8, CrossCoreRoute> = HashMap::new();
        for route in routes {
            if map.contains_key(&route.peer_core_id) {
                return Err(format!(
                    "duplicate peer_core_id {} in routes",
                    route.peer_core_id
                ));
            }
            map.insert(route.peer_core_id, route);
        }
        Self::validate_routes(&local, &map, allow_local_overlap)?;
        Ok(Self {
            local,
            routes: map,
            allow_local_overlap,
        })
    }

    /// Build from an existing `HashMap` keyed by peer `core_id`.
    /// The map key must equal `route.peer_core_id` for every entry.
    pub fn from_hash_map(
        local: CorePoolAssignment,
        routes: HashMap<u8, CrossCoreRoute>,
    ) -> Result<Self, String> {
        validate_single(&local)?;
        for (key, route) in &routes {
            if key != &route.peer_core_id {
                return Err(format!(
                    "map key {key} != route.peer_core_id {}",
                    route.peer_core_id
                ));
            }
        }
        Self::validate_routes(&local, &routes, false)?;
        Ok(Self {
            local,
            routes,
            allow_local_overlap: false,
        })
    }

    /// A map with only the local pool and no cross-Core routes.
    pub fn local_only(local: CorePoolAssignment) -> Result<Self, String> {
        Self::new(local, Vec::new())
    }

    fn validate_routes(
        local: &CorePoolAssignment,
        routes: &HashMap<u8, CrossCoreRoute>,
        allow_local_overlap: bool,
    ) -> Result<(), String> {
        // (network, prefix_len) -> owning peer, for ambiguity detection.
        let mut claimed: HashMap<(u32, u8), u8> = HashMap::new();
        for route in routes.values() {
            let peer = route.peer_core_id;
            if !(1..=16).contains(&peer) {
                return Err(format!("peer_core_id {peer} out of range 1..=16"));
            }
            if peer == local.core_id {
                return Err(format!(
                    "peer_core_id {peer} equals local core_id (self-route misconfiguration)"
                ));
            }
            for &(addr, prefix_len) in &route.allowed_prefixes {
                if prefix_len == 0 {
                    return Err(format!(
                        "core {}: allowed prefix {addr}/0 rejected (no default prefix)",
                        peer
                    ));
                }
                if prefix_len > 32 {
                    return Err(format!(
                        "core {}: allowed prefix {addr}/{prefix_len} has invalid prefix_len",
                        peer
                    ));
                }
                if u32::from(addr) & !ipv4_mask(prefix_len) != 0 {
                    return Err(format!(
                        "core {}: allowed prefix {addr}/{prefix_len} is not an aligned network address",
                        peer
                    ));
                }
                if cidr_overlaps(addr, prefix_len, local.pool_base, local.prefix_len) {
                    // Under the supernet exemption, only a strict supernet
                    // of the local pool is tolerated (LocalDelivery wins).
                    let (p_start, p_end) = cidr_interval(addr, prefix_len);
                    let (l_start, l_end) =
                        cidr_interval(local.pool_base, local.prefix_len);
                    let is_strict_supernet =
                        p_start <= l_start && p_end >= l_end && prefix_len < local.prefix_len;
                    if !(allow_local_overlap && is_strict_supernet) {
                        return Err(format!(
                            "core {}: allowed prefix {addr}/{prefix_len} overlaps local pool {}/{} (misconfiguration)",
                            peer, local.pool_base, local.prefix_len
                        ));
                    }
                }
                let key = (u32::from(addr), prefix_len);
                if let Some(&owner) = claimed.get(&key) {
                    if owner != peer {
                        return Err(format!(
                            "ambiguous prefix {addr}/{prefix_len} claimed by both core {owner} and core {peer}"
                        ));
                    }
                } else {
                    claimed.insert(key, peer);
                }
            }
        }
        Ok(())
    }

    /// The local pool assignment.
    pub fn local(&self) -> &CorePoolAssignment {
        &self.local
    }

    /// All routes, keyed by peer `core_id`.
    pub fn routes(&self) -> &HashMap<u8, CrossCoreRoute> {
        &self.routes
    }

    /// Route to a specific peer, if one is authorised.
    pub fn route_to_peer(&self, peer_core_id: u8) -> Option<&CrossCoreRoute> {
        self.routes.get(&peer_core_id)
    }

    /// Peer core ids in ascending order.
    pub fn peer_core_ids(&self) -> Vec<u8> {
        let mut ids: Vec<u8> = self.routes.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// Decide what to do with a packet destined for `dst_ip`.
    ///
    /// Local pool wins first; otherwise the longest matching authorised
    /// prefix wins. Construction guarantees no equal-length tie between
    /// different Cores, so the result is deterministic. No match ⇒ drop.
    pub fn route_decision(&self, dst_ip: Ipv4Addr) -> CrossCoreDecision {
        if cidr_contains(self.local.pool_base, self.local.prefix_len, dst_ip) {
            return CrossCoreDecision::LocalDelivery;
        }
        let mut best: Option<(u8, u8)> = None; // (prefix_len, peer_core_id)
        for route in self.routes.values() {
            for &(addr, prefix_len) in &route.allowed_prefixes {
                if cidr_contains(addr, prefix_len, dst_ip) {
                    let replace = match best {
                        None => true,
                        Some((best_len, best_peer)) => {
                            prefix_len > best_len
                                || (prefix_len == best_len && best_peer != route.peer_core_id
                                    && route.peer_core_id < best_peer)
                        }
                    };
                    if replace {
                        best = Some((prefix_len, route.peer_core_id));
                    }
                }
            }
        }
        match best {
            Some((matched_prefix_len, peer_core_id)) => {
                CrossCoreDecision::ForwardToCore {
                    peer_core_id,
                    matched_prefix_len,
                }
            }
            None => CrossCoreDecision::DropUnrouted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assignment(core_id: u8, base: &str, prefix_len: u8) -> CorePoolAssignment {
        CorePoolAssignment {
            core_id,
            pool_base: base.parse().unwrap(),
            prefix_len,
            home_device_range: home_device_range_for_core(core_id).unwrap_or(2..=15),
        }
    }

    fn local_core1() -> CorePoolAssignment {
        assignment(1, "10.20.1.0", 24)
    }

    #[test]
    fn overlapping_cidr_rejected() {
        // Different strings, same/intersecting CIDR intervals.
        let list = vec![
            assignment(1, "10.20.1.0", 24),
            assignment(2, "10.20.1.128", 25),
        ];
        let err = validate_pool_assignments(&list).unwrap_err();
        assert!(err.contains("overlaps"), "{err}");
    }

    #[test]
    fn adjacent_non_overlapping_pools_pass() {
        let list = vec![
            assignment(1, "10.20.1.0", 24),
            assignment(2, "10.20.2.0", 24),
            assignment(3, "10.20.3.0", 24),
        ];
        validate_pool_assignments(&list).unwrap();
    }

    #[test]
    fn unaligned_pool_base_rejected() {
        let list = vec![assignment(1, "10.20.1.5", 24)];
        let err = validate_pool_assignments(&list).unwrap_err();
        assert!(err.contains("not aligned"), "{err}");
        // Also unaligned for a /25.
        let list = vec![assignment(1, "10.20.1.64", 25)];
        assert!(validate_pool_assignments(&list).is_err());
    }

    #[test]
    fn invalid_core_id_duplicate_and_prefix_range_rejected() {
        assert!(validate_pool_assignments(&[assignment(0, "10.20.1.0", 24)]).is_err());
        assert!(validate_pool_assignments(&[assignment(17, "10.20.1.0", 24)]).is_err());
        let dup = vec![
            assignment(1, "10.20.1.0", 24),
            assignment(1, "10.20.2.0", 24),
        ];
        assert!(validate_pool_assignments(&dup).unwrap_err().contains("duplicate"));
        assert!(validate_pool_assignments(&[assignment(1, "10.20.0.0", 7)]).is_err());
        assert!(validate_pool_assignments(&[assignment(1, "10.20.1.0", 31)]).is_err());
    }

    #[test]
    fn home_range_out_of_bounds_or_overlapping_rejected() {
        let mut a = assignment(1, "10.20.1.0", 24);
        a.home_device_range = 1..=10;
        assert!(validate_pool_assignments(&[a.clone()]).is_err());
        a.home_device_range = 250..=252;
        assert!(validate_pool_assignments(&[a]).is_err());

        let mut b = assignment(2, "10.20.2.0", 24);
        b.home_device_range = 10..=20; // overlaps core 1's standard 2..=15
        let list = vec![assignment(1, "10.20.1.0", 24), b];
        assert!(validate_pool_assignments(&list).is_err());
    }

    #[test]
    fn lpm_prefers_longest_prefix() {
        // Local Core 1 owns 10.20.1.0/24. Core 2 is authorised for the
        // broad 10.20.0.0/16 (minus the local /24, which LocalDelivery
        // handles first), Core 5 for the narrow 10.20.2.0/24 inside it:
        // LPM must pick Core 5 for 10.20.2.77 and Core 2 for 10.20.9.1.
        // (The broad route is exempted from the local-overlap check via
        // `allow_local_overlap` because LocalDelivery takes precedence.)
        let map = CrossCoreDomainMap::new_with_local_overlap_allowed(
            local_core1(),
            vec![
                CrossCoreRoute {
                    peer_core_id: 2,
                    allowed_prefixes: vec![("10.20.0.0".parse().unwrap(), 16)],
                },
                CrossCoreRoute {
                    peer_core_id: 5,
                    allowed_prefixes: vec![("10.20.2.0".parse().unwrap(), 24)],
                },
            ],
        )
        .unwrap();
        assert_eq!(
            map.route_decision("10.20.2.77".parse().unwrap()),
            CrossCoreDecision::ForwardToCore {
                peer_core_id: 5,
                matched_prefix_len: 24
            }
        );
        assert_eq!(
            map.route_decision("10.20.9.1".parse().unwrap()),
            CrossCoreDecision::ForwardToCore {
                peer_core_id: 2,
                matched_prefix_len: 16
            }
        );
        // Local pool still wins over the broad cross-Core prefix.
        assert_eq!(
            map.route_decision("10.20.1.77".parse().unwrap()),
            CrossCoreDecision::LocalDelivery
        );
    }

    #[test]
    fn local_pool_is_local_delivery_and_unmatched_is_dropped() {
        let map = CrossCoreDomainMap::new(
            local_core1(),
            vec![CrossCoreRoute {
                peer_core_id: 2,
                allowed_prefixes: vec![("10.20.2.0".parse().unwrap(), 24)],
            }],
        )
        .unwrap();
        assert_eq!(
            map.route_decision("10.20.1.200".parse().unwrap()),
            CrossCoreDecision::LocalDelivery
        );
        assert_eq!(
            map.route_decision("192.168.9.9".parse().unwrap()),
            CrossCoreDecision::DropUnrouted
        );
    }

    #[test]
    fn same_length_prefix_two_cores_rejected_at_construction() {
        let err = CrossCoreDomainMap::new(
            local_core1(),
            vec![
                CrossCoreRoute {
                    peer_core_id: 2,
                    allowed_prefixes: vec![("10.20.2.0".parse().unwrap(), 24)],
                },
                CrossCoreRoute {
                    peer_core_id: 3,
                    allowed_prefixes: vec![("10.20.2.0".parse().unwrap(), 24)],
                },
            ],
        )
        .unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
    }

    #[test]
    fn default_prefix_and_local_overlap_rejected() {
        let default_route = CrossCoreDomainMap::new(
            local_core1(),
            vec![CrossCoreRoute {
                peer_core_id: 2,
                allowed_prefixes: vec![("0.0.0.0".parse().unwrap(), 0)],
            }],
        );
        assert!(default_route.is_err());

        // Supernet of the local pool overlaps it → misconfiguration.
        let overlapping = CrossCoreDomainMap::new(
            local_core1(),
            vec![CrossCoreRoute {
                peer_core_id: 2,
                allowed_prefixes: vec![("10.20.0.0".parse().unwrap(), 16)],
            }],
        );
        assert!(overlapping.unwrap_err().contains("overlaps local pool"));

        // Self-route rejected too.
        let self_route = CrossCoreDomainMap::new(
            local_core1(),
            vec![CrossCoreRoute {
                peer_core_id: 1,
                allowed_prefixes: vec![("10.20.9.0".parse().unwrap(), 24)],
            }],
        );
        assert!(self_route.is_err());
    }

    #[test]
    fn parse_pool_from_toml_first_cidr_and_home_mapping() {
        let toml = r#"
[core]
id = 2

[addressing]
pool = ["10.20.2.0/24", "10.20.99.0/24"]
"#;
        let a = parse_pool_from_toml(toml, 2).unwrap();
        assert_eq!(a.pool_base, "10.20.2.0".parse::<Ipv4Addr>().unwrap());
        assert_eq!(a.prefix_len, 24);
        assert_eq!(a.home_device_range, 18..=31);

        // Standard mapping: disjoint per core, core 16 capped at 251.
        assert_eq!(home_device_range_for_core(1).unwrap(), 2..=15);
        assert_eq!(home_device_range_for_core(16).unwrap(), 242..=251);
        let mut prev_end = 0u16;
        for id in 1..=16u8 {
            let r = home_device_range_for_core(id).unwrap();
            assert!(*r.start() > prev_end, "core {id} range overlaps previous");
            prev_end = *r.end();
        }
    }

    #[test]
    fn parse_pool_from_toml_errors() {
        assert!(parse_pool_from_toml("[addressing]\nother = 1\n", 1).is_err());
        assert!(parse_pool_from_toml("[addressing]\npool = [\"bogus\"]\n", 1).is_err());
        assert!(parse_pool_from_toml("[addressing]\npool = []\n", 1).is_err());
        assert!(
            parse_pool_from_toml("[addressing]\npool = [\"10.20.1.0/24\"]\n", 0).is_err()
        );
        // Pool in a different section must not be picked up.
        assert!(
            parse_pool_from_toml("[other]\npool = [\"10.20.1.0/24\"]\n", 1).is_err()
        );
    }

    #[test]
    fn from_hash_map_key_mismatch_rejected() {
        let mut routes = HashMap::new();
        routes.insert(
            9u8,
            CrossCoreRoute {
                peer_core_id: 2,
                allowed_prefixes: vec![("10.20.2.0".parse().unwrap(), 24)],
            },
        );
        assert!(CrossCoreDomainMap::from_hash_map(local_core1(), routes).is_err());
    }
}
