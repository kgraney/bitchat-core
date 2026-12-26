use std::collections::{HashMap, HashSet, VecDeque};

use bitchat_wire::{BitchatPacket, MessageType, BROADCAST_RECIPIENT_ID};

pub type PeerIdBytes = [u8; 8];

/// Default expiration for topology neighbor claims (60 s per `SOURCE_ROUTING.md` §8).
pub const DEFAULT_TOPOLOGY_ENTRY_TTL_MS: u64 = 60_000;
/// Maximum intermediate hops when originating a v2 source route (`SOURCE_ROUTING.md` §8).
pub const DEFAULT_MAX_INTERMEDIATE_HOPS: usize = 4;
/// Maximum direct neighbors retained per peer announcement.
pub const MAX_NEIGHBORS_PER_PEER: usize = 10;
/// Cooldown after a route failure before re-attempting source routing to the same destination.
pub const DEFAULT_ROUTE_FAILURE_COOLDOWN_MS: u64 = 60_000;
/// Most `(from, to)` route failures remembered at once.
pub const MAX_ROUTE_FAILURES: usize = 1_024;
/// Maximum tracked peers in the topology table (`MeshTopologyTracker.defaultMaxTrackedNodes = 512`).
pub const DEFAULT_MAX_TRACKED_NODES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphNode {
    pub peer_id: PeerIdBytes,
    pub nickname: Option<String>,
    pub v2_capable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphEdge {
    pub a: PeerIdBytes,
    pub b: PeerIdBytes,
    pub is_confirmed: bool,
    pub confirmed_by: Option<PeerIdBytes>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphSnapshot {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

struct NeighborClaim {
    neighbors: HashSet<PeerIdBytes>,
    packet_timestamp_ms: u64,
    observed_at_ms: u64,
}

/// Sans-I/O mesh topology graph built from verified announcements and v2 signals.
///
/// Enforces strict two-way confirmed edges (A announces B AND B announces A) for
/// source-route computation, v2-capability gating, and route-failure cooldowns.
pub struct MeshTopologyGraph {
    entry_ttl_ms: u64,
    failure_cooldown_ms: u64,
    max_tracked_nodes: usize,
    nicknames: HashMap<PeerIdBytes, (String, u64)>,
    claims: HashMap<PeerIdBytes, NeighborClaim>,
    v2_capable_until: HashMap<PeerIdBytes, u64>,
    route_failures: HashMap<(PeerIdBytes, PeerIdBytes), u64>,
}

impl Default for MeshTopologyGraph {
    fn default() -> Self {
        Self::new(
            DEFAULT_TOPOLOGY_ENTRY_TTL_MS,
            DEFAULT_ROUTE_FAILURE_COOLDOWN_MS,
        )
    }
}

impl MeshTopologyGraph {
    pub fn new(entry_ttl_ms: u64, failure_cooldown_ms: u64) -> Self {
        Self::with_capacity(entry_ttl_ms, failure_cooldown_ms, DEFAULT_MAX_TRACKED_NODES)
    }

    pub fn with_capacity(
        entry_ttl_ms: u64,
        failure_cooldown_ms: u64,
        max_tracked_nodes: usize,
    ) -> Self {
        Self {
            entry_ttl_ms,
            failure_cooldown_ms,
            max_tracked_nodes: max_tracked_nodes.max(1),
            nicknames: HashMap::new(),
            claims: HashMap::new(),
            v2_capable_until: HashMap::new(),
            route_failures: HashMap::new(),
        }
    }

    /// Update graph state from a verified `AnnouncementPacket`.
    ///
    /// - Ignores stale/equal `packet_timestamp_ms` neighbor updates (still refreshes nickname if changed)
    ///   while the claim they would replace is unexpired, so a peer whose clock was set back is
    ///   not shut out by its own expired claim
    /// - Preserves any existing neighbor claim when `neighbors` is `None` (TLV omitted);
    ///   passes `Some(&[])` to explicitly clear neighbors
    /// - Filters self-loops and caps at `MAX_NEIGHBORS_PER_PEER` (10)
    /// - Marks peer as v2-capable if `has_capabilities_tlv` is true (`SOURCE_ROUTING.md` §8)
    pub fn update_from_announcement(
        &mut self,
        origin: PeerIdBytes,
        nickname: Option<&str>,
        neighbors: Option<&[PeerIdBytes]>,
        has_capabilities_tlv: bool,
        packet_timestamp_ms: u64,
        now_ms: u64,
    ) -> bool {
        let mut changed = false;
        let is_stale_claim = self.claims.get(&origin).is_some_and(|prev| {
            prev.packet_timestamp_ms >= packet_timestamp_ms
                && now_ms.abs_diff(prev.observed_at_ms) <= self.entry_ttl_ms
        });
        if let Some(nick) = nickname {
            if !self.nicknames.contains_key(&origin)
                && self.nicknames.len() >= self.max_tracked_nodes
            {
                self.prune_expired(now_ms);
            }
            let nick_changed = self
                .nicknames
                .get(&origin)
                .is_none_or(|(existing, _)| existing.as_str() != nick);
            if (nick_changed || !is_stale_claim)
                && (self.nicknames.contains_key(&origin)
                    || self.nicknames.len() < self.max_tracked_nodes)
            {
                self.nicknames.insert(origin, (nick.to_string(), now_ms));
                if nick_changed {
                    changed = true;
                }
            }
        }
        if has_capabilities_tlv && !is_stale_claim {
            self.mark_v2_capable(origin, now_ms);
        }

        // Preserve existing neighbor claims when the announcement omitted the direct-neighbors TLV
        // (matching iOS `BLEAnnounceHandler` which only calls `updateTopology` when non-nil).
        let Some(list) = neighbors else {
            return changed;
        };

        if is_stale_claim {
            return changed;
        }
        if !self.claims.contains_key(&origin) && self.claims.len() >= self.max_tracked_nodes {
            self.prune_expired(now_ms);
            if self.claims.len() >= self.max_tracked_nodes {
                return changed;
            }
        }

        let mut new_set = HashSet::new();
        for &n in list {
            if n != origin {
                new_set.insert(n);
                if new_set.len() >= MAX_NEIGHBORS_PER_PEER {
                    break;
                }
            }
        }

        let neighbors_changed = self
            .claims
            .get(&origin)
            .is_none_or(|prev| prev.neighbors != new_set);
        self.claims.insert(
            origin,
            NeighborClaim {
                neighbors: new_set,
                packet_timestamp_ms,
                observed_at_ms: now_ms,
            },
        );
        changed || neighbors_changed
    }

    /// Update the local node's direct neighbor list, permitting same-millisecond updates and
    /// protecting the local root from eviction under remote announcement floods
    /// (matching iOS `MeshTopologyTracker.updateNeighbors(..., isLocal: true)`).
    pub fn update_local_neighbors(
        &mut self,
        local: PeerIdBytes,
        neighbors: &[PeerIdBytes],
        now_ms: u64,
    ) -> bool {
        let mut new_set = HashSet::new();
        for &n in neighbors {
            if n != local {
                new_set.insert(n);
                if new_set.len() >= MAX_NEIGHBORS_PER_PEER {
                    break;
                }
            }
        }

        if !self.claims.contains_key(&local) && self.claims.len() >= self.max_tracked_nodes {
            self.prune_expired(now_ms);
            if self.claims.len() >= self.max_tracked_nodes {
                // Evict oldest remote peer that is not a current direct neighbor, falling back
                // to the oldest remote peer so remote floods can never lock out the local root.
                let victim = self
                    .claims
                    .iter()
                    .filter(|(&p, _)| p != local && !new_set.contains(&p))
                    .min_by_key(|(&p, c)| (c.observed_at_ms, p))
                    .or_else(|| {
                        self.claims
                            .iter()
                            .filter(|(&p, _)| p != local)
                            .min_by_key(|(&p, c)| (c.observed_at_ms, p))
                    })
                    .map(|(&p, _)| p);
                if let Some(v) = victim {
                    self.claims.remove(&v);
                }
            }
        }

        let changed = self
            .claims
            .get(&local)
            .is_none_or(|prev| prev.neighbors != new_set);
        self.claims.insert(
            local,
            NeighborClaim {
                neighbors: new_set,
                packet_timestamp_ms: now_ms,
                observed_at_ms: now_ms,
            },
        );
        changed
    }

    /// Record that `peer` originated or relayed a v2 packet (or announced capabilities TLV).
    pub fn mark_v2_capable(&mut self, peer: PeerIdBytes, now_ms: u64) {
        if !self.v2_capable_until.contains_key(&peer)
            && self.v2_capable_until.len() >= self.max_tracked_nodes
        {
            self.prune_expired(now_ms);
            if self.v2_capable_until.len() >= self.max_tracked_nodes {
                // Prefer evicting an oldest unclaimed version-only entry when a claimed peer
                // needs a slot; never evict fresh claimed peers.
                if !self.claims.contains_key(&peer) {
                    return;
                }
                let victim = self
                    .v2_capable_until
                    .iter()
                    .filter(|(&p, _)| !self.claims.contains_key(&p))
                    .min_by_key(|(&p, &until)| (until, p))
                    .map(|(&p, _)| p);
                let Some(v) = victim else {
                    return;
                };
                self.v2_capable_until.remove(&v);
            }
        }
        self.v2_capable_until
            .insert(peer, now_ms.saturating_add(self.entry_ttl_ms));
    }

    pub fn is_v2_capable(&self, peer: PeerIdBytes, now_ms: u64) -> bool {
        self.v2_capable_until
            .get(&peer)
            .is_some_and(|&until| now_ms <= until)
    }

    /// Record a route failure so origination temporarily falls back to flooding for `(from, to)`.
    ///
    /// The pair comes from unauthenticated packets, so the number remembered is bounded.
    pub fn record_route_failure(&mut self, from: PeerIdBytes, to: PeerIdBytes, now_ms: u64) {
        if self.route_failures.len() >= MAX_ROUTE_FAILURES
            && !self.route_failures.contains_key(&(from, to))
        {
            let cooldown = self.failure_cooldown_ms;
            self.route_failures
                .retain(|_, &mut failed_at| now_ms.abs_diff(failed_at) < cooldown);
            if self.route_failures.len() >= MAX_ROUTE_FAILURES {
                let oldest = self
                    .route_failures
                    .iter()
                    .min_by_key(|(&pair, &failed_at)| (failed_at, pair))
                    .map(|(&pair, _)| pair);
                if let Some(pair) = oldest {
                    self.route_failures.remove(&pair);
                }
            }
        }
        self.route_failures.insert((from, to), now_ms);
    }

    pub fn has_recent_route_failure(
        &self,
        from: PeerIdBytes,
        to: PeerIdBytes,
        now_ms: u64,
    ) -> bool {
        self.route_failures
            .get(&(from, to))
            .is_some_and(|&failed_at| now_ms.abs_diff(failed_at) < self.failure_cooldown_ms)
    }

    /// Remove a peer completely (e.g., on verified Leave or timeout).
    pub fn remove_peer(&mut self, peer: PeerIdBytes) {
        self.nicknames.remove(&peer);
        self.claims.remove(&peer);
        self.v2_capable_until.remove(&peer);
        for claim in self.claims.values_mut() {
            claim.neighbors.remove(&peer);
        }
        self.route_failures
            .retain(|&(a, b), _| a != peer && b != peer);
    }

    /// Evict expired neighbor claims, stale nicknames, v2-capability records, and route-failure cooldowns.
    pub fn prune_expired(&mut self, now_ms: u64) {
        let ttl = self.entry_ttl_ms;
        self.claims
            .retain(|_, c| now_ms.saturating_sub(c.observed_at_ms) <= ttl);
        self.nicknames
            .retain(|_, &mut (_, observed_at_ms)| now_ms.saturating_sub(observed_at_ms) <= ttl);
        self.v2_capable_until
            .retain(|_, &mut until| now_ms <= until);
        let cd = self.failure_cooldown_ms;
        self.route_failures
            .retain(|_, &mut failed_at| now_ms.abs_diff(failed_at) < cd);
    }

    /// Return true iff both `a` and `b` have fresh, unexpired neighbor claims naming each other.
    pub fn has_confirmed_edge(&self, a: PeerIdBytes, b: PeerIdBytes, now_ms: u64) -> bool {
        if a == b {
            return false;
        }
        self.fresh_neighbors(a, now_ms)
            .is_some_and(|na| na.contains(&b))
            && self
                .fresh_neighbors(b, now_ms)
                .is_some_and(|nb| nb.contains(&a))
    }

    /// Deterministic snapshot of nodes and edges (confirmed and unconfirmed) at `now_ms`.
    pub fn snapshot(&self, now_ms: u64) -> GraphSnapshot {
        let mut all_nodes_set = HashSet::new();
        for (&p, &(_, observed_at_ms)) in &self.nicknames {
            if now_ms.saturating_sub(observed_at_ms) <= self.entry_ttl_ms {
                all_nodes_set.insert(p);
            }
        }
        for (&origin, claim) in &self.claims {
            if now_ms.saturating_sub(claim.observed_at_ms) <= self.entry_ttl_ms {
                all_nodes_set.insert(origin);
                for &n in &claim.neighbors {
                    all_nodes_set.insert(n);
                }
            }
        }
        let mut all_nodes: Vec<PeerIdBytes> = all_nodes_set.into_iter().collect();
        bitchat_wire::compact_sort_unstable_by(&mut all_nodes, Ord::cmp);

        let nodes = all_nodes
            .iter()
            .map(|&peer_id| GraphNode {
                peer_id,
                nickname: self
                    .nicknames
                    .get(&peer_id)
                    .and_then(|(nick, observed_at)| {
                        (now_ms.saturating_sub(*observed_at) <= self.entry_ttl_ms)
                            .then(|| nick.clone())
                    }),
                v2_capable: self.is_v2_capable(peer_id, now_ms),
            })
            .collect();

        let mut seen_pairs = HashSet::new();
        let mut edges = Vec::new();
        for (&source, claim) in &self.claims {
            if now_ms.saturating_sub(claim.observed_at_ms) > self.entry_ttl_ms {
                continue;
            }
            for &target in &claim.neighbors {
                let (a, b) = if source <= target {
                    (source, target)
                } else {
                    (target, source)
                };
                if !seen_pairs.insert((a, b)) {
                    continue;
                }
                let a_has_b = self
                    .fresh_neighbors(a, now_ms)
                    .is_some_and(|s| s.contains(&b));
                let b_has_a = self
                    .fresh_neighbors(b, now_ms)
                    .is_some_and(|s| s.contains(&a));
                if a_has_b && b_has_a {
                    edges.push(GraphEdge {
                        a,
                        b,
                        is_confirmed: true,
                        confirmed_by: None,
                    });
                } else if a_has_b {
                    edges.push(GraphEdge {
                        a,
                        b,
                        is_confirmed: false,
                        confirmed_by: Some(a),
                    });
                } else if b_has_a {
                    edges.push(GraphEdge {
                        a,
                        b,
                        is_confirmed: false,
                        confirmed_by: Some(b),
                    });
                }
            }
        }
        bitchat_wire::compact_sort_unstable_by(&mut edges, |x, y| (x.a, x.b).cmp(&(y.a, y.b)));

        GraphSnapshot { nodes, edges }
    }

    /// Compute shortest path of **intermediate hops only** (excluding `from` and `to`)
    /// over confirmed bidirectional edges using deterministic BFS.
    ///
    /// - Returns `None` if directly connected (0 intermediate hops needed), unreachable,
    ///   exceeding `max_intermediate_hops`, or if `require_v2_capable` is set and any
    ///   intermediate hop or `to` is not known to speak v2.
    pub fn find_source_route(
        &self,
        from: PeerIdBytes,
        to: PeerIdBytes,
        max_intermediate_hops: usize,
        require_v2_capable: bool,
        now_ms: u64,
    ) -> Option<Vec<PeerIdBytes>> {
        if from == to || max_intermediate_hops == 0 {
            return None;
        }
        if self.has_confirmed_edge(from, to, now_ms) {
            return None; // Direct 1-hop neighbor; no source route needed
        }
        if require_v2_capable && !self.is_v2_capable(to, now_ms) {
            return None;
        }

        // Build deterministic confirmed adjacency list
        let mut adj: HashMap<PeerIdBytes, Vec<PeerIdBytes>> = HashMap::new();
        for (&source, claim) in &self.claims {
            if now_ms.saturating_sub(claim.observed_at_ms) > self.entry_ttl_ms {
                continue;
            }
            for &target in &claim.neighbors {
                if self.has_confirmed_edge(source, target, now_ms) {
                    adj.entry(source).or_default().push(target);
                }
            }
        }
        for list in adj.values_mut() {
            bitchat_wire::compact_sort_unstable_by(list, |a, b| a.cmp(b));
            list.dedup();
        }

        let mut visited: HashSet<PeerIdBytes> = HashSet::new();
        let mut parent: HashMap<PeerIdBytes, PeerIdBytes> = HashMap::new();
        let mut queue: VecDeque<(PeerIdBytes, usize)> = VecDeque::new();

        visited.insert(from);
        queue.push_back((from, 0));

        while let Some((curr, depth)) = queue.pop_front() {
            if depth > max_intermediate_hops {
                continue;
            }
            let Some(neighbors) = adj.get(&curr) else {
                continue;
            };
            for &next in neighbors {
                if next == to {
                    // Reconstruct intermediate hops (exclude `from` and `to`).
                    let mut hops = Vec::new();
                    let mut back = curr;
                    while back != from {
                        hops.push(back);
                        back = parent[&back];
                    }
                    hops.reverse();
                    if !hops.is_empty() && hops.len() <= max_intermediate_hops {
                        return Some(hops);
                    }
                    return None;
                }
                if depth == max_intermediate_hops {
                    continue; // Cannot add another intermediate hop
                }
                if require_v2_capable && !self.is_v2_capable(next, now_ms) {
                    continue;
                }
                if visited.insert(next) {
                    parent.insert(next, curr);
                    queue.push_back((next, depth + 1));
                }
            }
        }

        None
    }

    /// Pure packet/header origination gate check (Gates 0–4 of `SOURCE_ROUTING.md` §8
    /// and iOS `BLESourceRouteOriginationPolicy`).
    ///
    /// Returns `Some(recipient)` iff the packet is eligible for source-route origination:
    /// - Gate 0: Not already routed (`route.is_none()`) and not a raw `Fragment`
    /// - Gate 1: Authored locally (`sender_id == local_peer_id`)
    /// - Gate 2: Directed 8-byte unicast recipient (neither broadcast nor self)
    /// - Gate 3: TTL headroom (`ttl > 1`)
    /// - Gate 4: Recipient not directly connected
    pub fn check_source_route_packet_gates(
        packet: &BitchatPacket,
        local_peer_id: PeerIdBytes,
        directly_connected_peers: &[PeerIdBytes],
    ) -> Option<PeerIdBytes> {
        // Gate 0: Never attach a source route to an already-routed packet or a raw Fragment
        if packet.route.is_some() || packet.packet_type == MessageType::Fragment.as_u8() {
            return None;
        }
        // Gate 1: Authored locally
        if packet.sender_id.as_slice() != local_peer_id.as_slice() {
            return None;
        }
        // Gate 2: Directed unicast recipient (not broadcast)
        let recipient_slice = packet.recipient_id.as_deref()?;
        let recipient: PeerIdBytes = recipient_slice.try_into().ok()?;
        if recipient == BROADCAST_RECIPIENT_ID || recipient == local_peer_id {
            return None;
        }
        // Gate 3: TTL headroom (> 1; link-local TTL 0/1 never routed)
        if packet.ttl <= 1 {
            return None;
        }
        // Gate 4: Recipient not directly connected
        if directly_connected_peers.contains(&recipient) {
            return None;
        }
        Some(recipient)
    }

    /// Evaluate all gates of `SOURCE_ROUTING.md` §8 (`BLESourceRouteOriginationPolicy`)
    /// and return the intermediate hops to attach if origination is permitted.
    pub fn plan_source_route_for_packet(
        &self,
        packet: &BitchatPacket,
        local_peer_id: PeerIdBytes,
        directly_connected_peers: &[PeerIdBytes],
        now_ms: u64,
    ) -> Option<Vec<PeerIdBytes>> {
        let recipient =
            Self::check_source_route_packet_gates(packet, local_peer_id, directly_connected_peers)?;
        // Gate 6: No recent route failure cooldown
        if self.has_recent_route_failure(local_peer_id, recipient, now_ms) {
            return None;
        }
        // Gate 5: Complete confirmed v2-capable path within 4 intermediate hops
        self.find_source_route(
            local_peer_id,
            recipient,
            DEFAULT_MAX_INTERMEDIATE_HOPS,
            true,
            now_ms,
        )
    }

    fn fresh_neighbors(&self, peer: PeerIdBytes, now_ms: u64) -> Option<&HashSet<PeerIdBytes>> {
        let claim = self.claims.get(&peer)?;
        if now_ms.saturating_sub(claim.observed_at_ms) <= self.entry_ttl_ms {
            Some(&claim.neighbors)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembered_route_failures_are_bounded_and_keep_the_newest() {
        let mut g = MeshTopologyGraph::default();
        let me = [1; 8];
        for i in 0..5_000u64 {
            g.record_route_failure(me, i.to_be_bytes(), 1_000_000 + i);
        }
        assert_eq!(g.route_failures.len(), MAX_ROUTE_FAILURES);
        assert!(g.has_recent_route_failure(me, 4_999u64.to_be_bytes(), 1_005_000));
        assert!(!g.has_recent_route_failure(me, 0u64.to_be_bytes(), 1_005_000));
        // A failure stamped before the clock was set back does not block the route for a day.
        g.record_route_failure(me, [9; 8], 87_400_000);
        assert!(!g.has_recent_route_failure(me, [9; 8], 1_000_000));
    }
}
