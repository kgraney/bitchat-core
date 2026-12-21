use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use bitchat_wire::{BitchatPacket, BROADCAST_RECIPIENT_ID};

pub type PeerIdBytes = [u8; 8];

/// Default expiration for topology neighbor claims (60 s per `SOURCE_ROUTING.md` §8).
pub const DEFAULT_TOPOLOGY_ENTRY_TTL_MS: u64 = 60_000;
/// Maximum intermediate hops when originating a v2 source route (`SOURCE_ROUTING.md` §8).
pub const DEFAULT_MAX_INTERMEDIATE_HOPS: usize = 4;
/// Maximum direct neighbors retained per peer announcement.
pub const MAX_NEIGHBORS_PER_PEER: usize = 10;
/// Cooldown after a route failure before re-attempting source routing to the same destination.
pub const DEFAULT_ROUTE_FAILURE_COOLDOWN_MS: u64 = 30_000;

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
    neighbors: BTreeSet<PeerIdBytes>,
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
    nicknames: HashMap<PeerIdBytes, String>,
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
        Self {
            entry_ttl_ms,
            failure_cooldown_ms,
            nicknames: HashMap::new(),
            claims: HashMap::new(),
            v2_capable_until: HashMap::new(),
            route_failures: HashMap::new(),
        }
    }

    /// Update graph state from a verified `AnnouncementPacket`.
    ///
    /// - Ignores stale/equal `packet_timestamp_ms` neighbor updates (still refreshes nickname if changed)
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
        if let Some(nick) = nickname {
            if self.nicknames.get(&origin).map(String::as_str) != Some(nick) {
                self.nicknames.insert(origin, nick.to_string());
                changed = true;
            }
        }
        if has_capabilities_tlv {
            self.mark_v2_capable(origin, now_ms);
        }

        if let Some(prev) = self.claims.get(&origin) {
            if prev.packet_timestamp_ms >= packet_timestamp_ms {
                return changed;
            }
        }

        let mut new_set = BTreeSet::new();
        if let Some(list) = neighbors {
            for &n in list {
                if n != origin {
                    new_set.insert(n);
                    if new_set.len() >= MAX_NEIGHBORS_PER_PEER {
                        break;
                    }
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

    /// Record that `peer` originated or relayed a v2 packet (or announced capabilities TLV).
    pub fn mark_v2_capable(&mut self, peer: PeerIdBytes, now_ms: u64) {
        self.v2_capable_until
            .insert(peer, now_ms.saturating_add(self.entry_ttl_ms));
    }

    pub fn is_v2_capable(&self, peer: PeerIdBytes, now_ms: u64) -> bool {
        self.v2_capable_until
            .get(&peer)
            .is_some_and(|&until| now_ms <= until)
    }

    /// Record a route failure so origination temporarily falls back to flooding for `(from, to)`.
    pub fn record_route_failure(&mut self, from: PeerIdBytes, to: PeerIdBytes, now_ms: u64) {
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
            .is_some_and(|&failed_at| now_ms.saturating_sub(failed_at) < self.failure_cooldown_ms)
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

    /// Evict expired neighbor claims, v2-capability records, and route-failure cooldowns.
    pub fn prune_expired(&mut self, now_ms: u64) {
        let ttl = self.entry_ttl_ms;
        self.claims
            .retain(|_, c| now_ms.saturating_sub(c.observed_at_ms) <= ttl);
        self.v2_capable_until
            .retain(|_, &mut until| now_ms <= until);
        let cd = self.failure_cooldown_ms;
        self.route_failures
            .retain(|_, &mut failed_at| now_ms.saturating_sub(failed_at) < cd);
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
        let mut all_nodes = BTreeSet::new();
        for &p in self.nicknames.keys() {
            all_nodes.insert(p);
        }
        for (&origin, claim) in &self.claims {
            if now_ms.saturating_sub(claim.observed_at_ms) <= self.entry_ttl_ms {
                all_nodes.insert(origin);
                for &n in &claim.neighbors {
                    all_nodes.insert(n);
                }
            }
        }

        let nodes = all_nodes
            .iter()
            .map(|&peer_id| GraphNode {
                peer_id,
                nickname: self.nicknames.get(&peer_id).cloned(),
                v2_capable: self.is_v2_capable(peer_id, now_ms),
            })
            .collect();

        let mut seen_pairs = BTreeSet::new();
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
        edges.sort_by_key(|e| (e.a, e.b));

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
        let mut adj: BTreeMap<PeerIdBytes, Vec<PeerIdBytes>> = BTreeMap::new();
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
            list.sort_unstable();
            list.dedup();
        }

        let mut visited: BTreeSet<PeerIdBytes> = BTreeSet::new();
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

    /// Evaluate all 6 gates of `SOURCE_ROUTING.md` §8 (`BLESourceRouteOriginationPolicy`)
    /// and return the intermediate hops to attach if origination is permitted.
    pub fn plan_source_route_for_packet(
        &self,
        packet: &BitchatPacket,
        local_peer_id: PeerIdBytes,
        directly_connected_peers: &[PeerIdBytes],
        now_ms: u64,
    ) -> Option<Vec<PeerIdBytes>> {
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

    fn fresh_neighbors(&self, peer: PeerIdBytes, now_ms: u64) -> Option<&BTreeSet<PeerIdBytes>> {
        let claim = self.claims.get(&peer)?;
        if now_ms.saturating_sub(claim.observed_at_ms) <= self.entry_ttl_ms {
            Some(&claim.neighbors)
        } else {
            None
        }
    }
}
