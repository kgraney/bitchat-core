//! Pure sans-I/O BLE transport-layer policy, scheduling, spooling, and media-receipt state
//! machines matching iOS `BLEMeshPingHandler`, `BLEBroadcastFanout`, `BLEFragmentHandler`,
//! `BLERelayHandler`, `BLERouteForwarder`, `BLESessionEventHandler`, `PrivateMediaReceiptStore`,
//! `BLEConnectionScheduler`, and `BLEConnectionManager`.

use std::collections::{HashMap, HashSet, VecDeque};

use bitchat_wire::{compact_sort_unstable_by, BitchatPacket, MessageType};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// 1. BLE Mesh Ping / Pong RTT Tracker & Physical-Link Rate Limiter
// ---------------------------------------------------------------------------

pub const BLE_PING_TIMEOUT_MS: u64 = 10_000;
pub const BLE_PING_RATE_LIMIT_MAX: usize = 5;
pub const BLE_PING_RATE_WINDOW_MS: u64 = 10_000;

/// Physical BLE ingress link identifier — rate limits MUST key by physical link (never by
/// attacker-claimed `PeerID` in the packet header).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BleIngressLinkId {
    Peripheral(String),
    Central(String),
}

#[derive(Debug, Clone)]
struct PendingPingProbe {
    peer_id: String,
    sent_at_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct BleMeshPingTracker {
    probes: HashMap<[u8; 8], PendingPingProbe>,
    inbound_windows: HashMap<BleIngressLinkId, VecDeque<u64>>,
}

impl BleMeshPingTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_probe(&mut self, nonce: [u8; 8], peer_id: String, now_ms: u64) {
        self.prune_expired_probes(now_ms);
        self.probes.insert(
            nonce,
            PendingPingProbe {
                peer_id: peer_id.to_ascii_lowercase(),
                sent_at_ms: now_ms,
            },
        );
    }

    /// Single-use `(nonce, peer_id)` match returning measured RTT in milliseconds if within 10s.
    pub fn match_pong(&mut self, nonce: [u8; 8], peer_id: &str, now_ms: u64) -> Option<u64> {
        self.prune_expired_probes(now_ms);
        let probe = self.probes.get(&nonce)?;
        if !probe.peer_id.eq_ignore_ascii_case(peer_id) {
            return None;
        }
        let removed = self.probes.remove(&nonce)?;
        let elapsed = now_ms.saturating_sub(removed.sent_at_ms);
        if elapsed >= BLE_PING_TIMEOUT_MS {
            return None;
        }
        Some(elapsed)
    }

    /// Sliding-window inbound PING rate limiter (`5 / 10s` per physical BLE link).
    pub fn allow_inbound_ping(&mut self, link: &BleIngressLinkId, now_ms: u64) -> bool {
        self.inbound_windows.retain(|_, q| {
            crate::pull_back_future_stamps(q, now_ms);
            while let Some(&ts) = q.front() {
                if now_ms.saturating_sub(ts) >= BLE_PING_RATE_WINDOW_MS {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
        let window = self.inbound_windows.entry(link.clone()).or_default();
        if window.len() >= BLE_PING_RATE_LIMIT_MAX {
            return false;
        }
        window.push_back(now_ms);
        true
    }

    pub fn prune_expired_probes(&mut self, now_ms: u64) -> usize {
        let before = self.probes.len();
        self.probes
            .retain(|_, p| now_ms.saturating_sub(p.sent_at_ms) < BLE_PING_TIMEOUT_MS);
        before.saturating_sub(self.probes.len())
    }

    pub fn clear(&mut self) {
        self.probes.clear();
        self.inbound_windows.clear();
    }
}

// ---------------------------------------------------------------------------
// 2. BLE Broadcast Fanout & Directed Single-Link Selector
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleLinkTarget {
    pub link_id: String,
    pub peer_id: Option<String>,
    pub is_peripheral: bool,
    pub is_writable: bool,
}

/// Deterministic subset count `k = min(n, bitlen(n - 1) + 1)` for `n >= 2` (and `n` for `n <= 1`).
pub const fn ble_fanout_subset_size(n: usize) -> usize {
    if n <= 1 {
        return n;
    }
    let bitlen = (usize::BITS - (n - 1).leading_zeros()) as usize;
    let k = bitlen + 1;
    if k < n {
        k
    } else {
        n
    }
}

/// Packet types that MUST bypass probabilistic/subset fanout pruning and fan out to all unique peers.
pub const fn ble_fanout_bypasses_subset(msg_type: MessageType) -> bool {
    matches!(
        msg_type,
        MessageType::Fragment
            | MessageType::Announce
            | MessageType::AnnounceV2
            | MessageType::RequestSync
            | MessageType::VoiceFrame
            | MessageType::NostrCarrier
    )
}

/// Selects the outbound BLE links for a packet enforcing:
/// 1. Writable-only filter & loopback (`exclude_link_id`) suppression.
/// 2. Directed single-link preference (`recipient_peer_id`): sends ONLY to the bound link, and if
///    that bound link is `exclude_link_id`, returns empty (NEVER floods back onto the mesh!).
/// 3. Duplicate link collapse per `peer_id` preferring `preferred_peripheral_link` > peripheral >
///    central > lexical `link_id`.
/// 4. Deterministic logarithmic subset selection (`k = min(n, bitlen(n - 1) + 1)`) ranked by
///    `SHA256(message_id + "::" + link_id)` for broadcast traffic (skipping Fragment/Announce/
///    RequestSync/VoiceFrame/NostrCarrier).
pub fn select_ble_fanout_targets(
    links: &[BleLinkTarget],
    msg_type: MessageType,
    message_id: &str,
    recipient_peer_id: Option<&str>,
    exclude_link_id: Option<&str>,
    preferred_peripheral_link: Option<&str>,
) -> Vec<String> {
    // Directed packet targeting a specific peer: check if a bound link exists first.
    if let Some(target_peer) = recipient_peer_id {
        let mut matching: Vec<&BleLinkTarget> = links
            .iter()
            .filter(|l| {
                l.is_writable
                    && l.peer_id
                        .as_deref()
                        .is_some_and(|p| p.eq_ignore_ascii_case(target_peer))
            })
            .collect();
        if !matching.is_empty() {
            // If every bound link to this recipient is the excluded ingress link, do NOT flood!
            matching.retain(|l| exclude_link_id != Some(l.link_id.as_str()));
            if matching.is_empty() {
                return Vec::new();
            }
            compact_sort_unstable_by(&mut matching, |a, b| {
                let a_pref = preferred_peripheral_link == Some(a.link_id.as_str());
                let b_pref = preferred_peripheral_link == Some(b.link_id.as_str());
                b_pref
                    .cmp(&a_pref)
                    .then_with(|| b.is_peripheral.cmp(&a.is_peripheral))
                    .then_with(|| a.link_id.cmp(&b.link_id))
            });
            return vec![matching[0].link_id.clone()];
        }
    }

    // Collapse duplicate links for the same bound peer_id; keep unbound writable links distinct.
    let mut best_per_peer: HashMap<String, &BleLinkTarget> = HashMap::new();
    let mut unbound: Vec<&BleLinkTarget> = Vec::new();
    for link in links {
        if !link.is_writable || exclude_link_id == Some(link.link_id.as_str()) {
            continue;
        }
        match &link.peer_id {
            Some(pid) => {
                let norm = pid.to_ascii_lowercase();
                let replace = match best_per_peer.get(&norm) {
                    None => true,
                    Some(cur) => {
                        let new_pref = preferred_peripheral_link == Some(link.link_id.as_str());
                        let cur_pref = preferred_peripheral_link == Some(cur.link_id.as_str());
                        (new_pref, link.is_peripheral, cur.link_id.as_str())
                            > (cur_pref, cur.is_peripheral, link.link_id.as_str())
                    }
                };
                if replace {
                    best_per_peer.insert(norm, link);
                }
            }
            None => unbound.push(link),
        }
    }

    let mut collapsed: Vec<&BleLinkTarget> = best_per_peer.into_values().chain(unbound).collect();
    compact_sort_unstable_by(&mut collapsed, |a, b| a.link_id.cmp(&b.link_id));

    if ble_fanout_bypasses_subset(msg_type) || collapsed.len() <= 2 {
        return collapsed.into_iter().map(|l| l.link_id.clone()).collect();
    }

    let k = ble_fanout_subset_size(collapsed.len());
    let mut ranked: Vec<([u8; 32], String)> = collapsed
        .into_iter()
        .map(|l| {
            let mut h = Sha256::new();
            h.update(message_id.as_bytes());
            h.update(b"::");
            h.update(l.link_id.as_bytes());
            let score: [u8; 32] = h.finalize().into();
            (score, l.link_id.clone())
        })
        .collect();
    compact_sort_unstable_by(&mut ranked, |a, b| {
        a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1))
    });
    ranked.truncate(k);
    ranked.into_iter().map(|(_, id)| id).collect()
}

// ---------------------------------------------------------------------------
// 3. BLE Outbound Fragment Transfer Scheduler (Cap 2, Audience Dedup, HOL-Safe)
// ---------------------------------------------------------------------------

pub const BLE_MAX_CONCURRENT_FRAGMENT_TRANSFERS: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BleTransferAudience {
    Broadcast,
    DirectPeer(String),
    DirectLink(String),
}

impl BleTransferAudience {
    /// Returns `true` if `self` covers `other` (Broadcast covers all; same peer/link covers itself).
    pub fn covers(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Broadcast, _) => true,
            (Self::DirectPeer(a), Self::DirectPeer(b)) => a.eq_ignore_ascii_case(b),
            (Self::DirectLink(a), Self::DirectLink(b)) => a == b,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleOutboundTransferJob {
    pub job_id: u64,
    pub content_key: String,
    pub transfer_id: Option<String>,
    pub audience: BleTransferAudience,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BleTransferSubmitOutcome {
    StartNow,
    Queued,
    Deduplicated,
    RejectedDirectLinkBusy,
}

#[derive(Debug, Clone)]
pub struct BleOutboundFragmentTransferScheduler {
    max_concurrent: usize,
    active: Vec<BleOutboundTransferJob>,
    pending: VecDeque<BleOutboundTransferJob>,
}

impl Default for BleOutboundFragmentTransferScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl BleOutboundFragmentTransferScheduler {
    pub fn new() -> Self {
        Self::with_max_concurrent(BLE_MAX_CONCURRENT_FRAGMENT_TRANSFERS)
    }

    pub fn with_max_concurrent(max_concurrent: usize) -> Self {
        Self {
            max_concurrent: max_concurrent.max(1),
            active: Vec::new(),
            pending: VecDeque::new(),
        }
    }

    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    fn is_covered_by_existing(&self, job: &BleOutboundTransferJob) -> bool {
        if job.transfer_id.is_some() {
            return false; // Media transfers with explicit transfer_id NEVER content-dedup!
        }
        self.active.iter().chain(self.pending.iter()).any(|e| {
            e.transfer_id.is_none()
                && e.content_key == job.content_key
                && e.audience.covers(&job.audience)
        })
    }

    fn audience_is_active(&self, audience: &BleTransferAudience) -> bool {
        self.active
            .iter()
            .any(|a| a.audience.covers(audience) || audience.covers(&a.audience))
    }

    pub fn submit(&mut self, job: BleOutboundTransferJob) -> BleTransferSubmitOutcome {
        if self.is_covered_by_existing(&job) {
            return BleTransferSubmitOutcome::Deduplicated;
        }
        if self.active.len() < self.max_concurrent && !self.audience_is_active(&job.audience) {
            self.active.push(job);
            return BleTransferSubmitOutcome::StartNow;
        }
        // Strict direct-link transfers start immediately or reject (never queued).
        if matches!(job.audience, BleTransferAudience::DirectLink(_)) {
            return BleTransferSubmitOutcome::RejectedDirectLinkBusy;
        }
        self.pending.push_back(job);
        BleTransferSubmitOutcome::Queued
    }

    /// Marks `job_id` complete and returns any head-of-line-safe pending jobs ready to start now.
    pub fn finish(&mut self, job_id: u64) -> Vec<BleOutboundTransferJob> {
        self.active.retain(|j| j.job_id != job_id);
        let mut started = Vec::new();
        while self.active.len() < self.max_concurrent {
            // Head-of-line-safe scan: find first pending job whose audience is not currently blocked.
            let next_pos = self
                .pending
                .iter()
                .position(|cand| !self.audience_is_active(&cand.audience));
            let Some(pos) = next_pos else {
                break;
            };
            let job = self.pending.remove(pos).unwrap();
            self.active.push(job.clone());
            started.push(job);
        }
        started
    }

    pub fn clear(&mut self) {
        self.active.clear();
        self.pending.clear();
    }
}

// ---------------------------------------------------------------------------
// 4. BLE Scheduled Relay Store (Cap 512, Priority-Protected Eviction)
// ---------------------------------------------------------------------------

pub const BLE_SCHEDULED_RELAY_CAP: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BleRelayPriority {
    Low = 0,
    Normal = 1,
    High = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledBleRelay {
    pub id: String,
    pub priority: BleRelayPriority,
    pub due_at_ms: u64,
    pub seq: u64,
    pub payload_bytes: Vec<u8>,
}

/// Bounded (512) scheduled relay store: when full, evicts the oldest lowest-priority entry
/// ONLY if `victim.priority <= incoming.priority` (so Low traffic can NEVER evict Normal/High!).
#[derive(Debug, Clone)]
pub struct BleScheduledRelayStore {
    capacity: usize,
    next_seq: u64,
    entries: Vec<ScheduledBleRelay>,
}

impl Default for BleScheduledRelayStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BleScheduledRelayStore {
    pub fn new() -> Self {
        Self::with_capacity(BLE_SCHEDULED_RELAY_CAP)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_seq: 0,
            entries: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn schedule(
        &mut self,
        id: String,
        priority: BleRelayPriority,
        due_at_ms: u64,
        payload_bytes: Vec<u8>,
    ) -> bool {
        if self.entries.iter().any(|e| e.id == id) {
            return false;
        }
        if self.entries.len() >= self.capacity {
            let victim = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| e.priority <= priority)
                .min_by_key(|(_, e)| (e.priority, e.seq))
                .map(|(idx, _)| idx);
            let Some(idx) = victim else {
                return false;
            };
            self.entries.remove(idx);
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.push(ScheduledBleRelay {
            id,
            priority,
            due_at_ms,
            seq: self.next_seq,
            payload_bytes,
        });
        true
    }

    pub fn drain_due(&mut self, now_ms: u64) -> Vec<ScheduledBleRelay> {
        let mut due = Vec::new();
        let mut keep = Vec::with_capacity(self.entries.len());
        for e in self.entries.drain(..) {
            if e.due_at_ms <= now_ms {
                due.push(e);
            } else {
                keep.push(e);
            }
        }
        self.entries = keep;
        compact_sort_unstable_by(&mut due, |a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.due_at_ms.cmp(&b.due_at_ms))
                .then_with(|| a.seq.cmp(&b.seq))
        });
        due
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

// ---------------------------------------------------------------------------
// 5. BLE Directed Relay Spool (Cap 512, 2 MiB Retained Payload Budget, 60s TTL)
// ---------------------------------------------------------------------------

pub const BLE_DIRECTED_RELAY_CAP: usize = 512;
pub const BLE_DIRECTED_RELAY_MAX_BYTES: usize = 2 * 1024 * 1024;
pub const BLE_DIRECTED_RELAY_TTL_MS: u64 = 60_000;

#[derive(Debug, Clone)]
pub struct DirectedRelayEntry {
    pub packet_id: [u8; 16],
    pub target_peer_id: String,
    pub packet: BitchatPacket,
    pub enqueued_at_ms: u64,
    pub retained_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct BleDirectedRelaySpool {
    max_entries: usize,
    max_bytes: usize,
    ttl_ms: u64,
    total_bytes: usize,
    entries: VecDeque<DirectedRelayEntry>,
    seen_ids: HashSet<[u8; 16]>,
}

impl Default for BleDirectedRelaySpool {
    fn default() -> Self {
        Self::new()
    }
}

impl BleDirectedRelaySpool {
    pub fn new() -> Self {
        Self::with_limits(
            BLE_DIRECTED_RELAY_CAP,
            BLE_DIRECTED_RELAY_MAX_BYTES,
            BLE_DIRECTED_RELAY_TTL_MS,
        )
    }

    pub fn with_limits(max_entries: usize, max_bytes: usize, ttl_ms: u64) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(1),
            ttl_ms: ttl_ms.max(1),
            total_bytes: 0,
            entries: VecDeque::new(),
            seen_ids: HashSet::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let mut removed = 0usize;
        while let Some(front) = self.entries.front() {
            if now_ms.saturating_sub(front.enqueued_at_ms) >= self.ttl_ms {
                if let Some(old) = self.entries.pop_front() {
                    self.total_bytes = self.total_bytes.saturating_sub(old.retained_bytes);
                    self.seen_ids.remove(&old.packet_id);
                    removed += 1;
                }
            } else {
                break;
            }
        }
        removed
    }

    pub fn enqueue(&mut self, target_peer_id: String, packet: BitchatPacket, now_ms: u64) -> bool {
        self.prune_expired(now_ms);
        let retained = packet.retained_payload_bytes();
        if retained > self.max_bytes {
            return false;
        }
        let pid = packet.compute_packet_id();
        if self.seen_ids.contains(&pid) {
            return false;
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries
                || self.total_bytes.saturating_add(retained) > self.max_bytes)
        {
            if let Some(old) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(old.retained_bytes);
                self.seen_ids.remove(&old.packet_id);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(retained);
        self.seen_ids.insert(pid);
        self.entries.push_back(DirectedRelayEntry {
            packet_id: pid,
            target_peer_id: target_peer_id.to_ascii_lowercase(),
            packet,
            enqueued_at_ms: now_ms,
            retained_bytes: retained,
        });
        true
    }

    pub fn drain_for_peer(&mut self, peer_id: &str, now_ms: u64) -> Vec<BitchatPacket> {
        self.prune_expired(now_ms);
        let mut out = Vec::new();
        let mut kept = VecDeque::with_capacity(self.entries.len());
        while let Some(entry) = self.entries.pop_front() {
            if entry.target_peer_id.eq_ignore_ascii_case(peer_id) {
                self.total_bytes = self.total_bytes.saturating_sub(entry.retained_bytes);
                self.seen_ids.remove(&entry.packet_id);
                out.push(entry.packet);
            } else {
                kept.push_back(entry);
            }
        }
        self.entries = kept;
        out
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.seen_ids.clear();
        self.total_bytes = 0;
    }
}

// ---------------------------------------------------------------------------
// 6. BLE Source-Route Failure Cache & 6-Step Route Forwarding Policy
// ---------------------------------------------------------------------------

pub const BLE_ROUTE_CONFIRMATION_WINDOW_MS: u64 = 10_000;
pub const BLE_ROUTE_SUPPRESSION_WINDOW_MS: u64 = 60_000;
pub const BLE_ROUTE_PRUNE_AGE_MS: u64 = 70_000;

#[derive(Debug, Clone, Default)]
struct RouteFailureRecord {
    pending_since_ms: Option<u64>,
    suppressed_until_ms: Option<u64>,
    last_touched_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct BleSourceRouteFailureCache {
    records: HashMap<String, RouteFailureRecord>,
}

impl BleSourceRouteFailureCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts the 10s confirmation window ONLY if one is not already pending.
    pub fn note_routed_send(&mut self, peer_id: &str, now_ms: u64) {
        let key = peer_id.to_ascii_lowercase();
        let rec = self.records.entry(key).or_default();
        if rec.pending_since_ms.is_none() {
            rec.pending_since_ms = Some(now_ms);
        }
        rec.last_touched_ms = now_ms;
    }

    /// Clears `pending_since_ms` on inbound activity WITHOUT lifting an active 60s suppression!
    pub fn note_inbound_activity(&mut self, peer_id: &str, now_ms: u64) {
        let key = peer_id.to_ascii_lowercase();
        if let Some(rec) = self.records.get_mut(&key) {
            rec.pending_since_ms = None;
            rec.last_touched_ms = now_ms;
        }
    }

    /// Explicitly marks a peer's source route suppressed for 60s.
    pub fn mark_suppressed(&mut self, peer_id: &str, now_ms: u64) {
        let key = peer_id.to_ascii_lowercase();
        let rec = self.records.entry(key).or_default();
        rec.pending_since_ms = None;
        rec.suppressed_until_ms = Some(now_ms.saturating_add(BLE_ROUTE_SUPPRESSION_WINDOW_MS));
        rec.last_touched_ms = now_ms;
    }

    /// Returns `true` if source routing to `peer_id` is suppressed (promoting an expired 10s
    /// unconfirmed send into a 60s suppression window).
    pub fn is_suppressed(&mut self, peer_id: &str, now_ms: u64) -> bool {
        let key = peer_id.to_ascii_lowercase();
        let Some(rec) = self.records.get_mut(&key) else {
            return false;
        };
        if let Some(pending) = rec.pending_since_ms {
            if now_ms < pending {
                rec.pending_since_ms = Some(now_ms);
            } else if now_ms.saturating_sub(pending) >= BLE_ROUTE_CONFIRMATION_WINDOW_MS {
                rec.pending_since_ms = None;
                rec.suppressed_until_ms =
                    Some(now_ms.saturating_add(BLE_ROUTE_SUPPRESSION_WINDOW_MS));
                rec.last_touched_ms = now_ms;
            }
        }
        if let Some(until) = rec.suppressed_until_ms {
            if now_ms < until && until.saturating_sub(now_ms) <= BLE_ROUTE_SUPPRESSION_WINDOW_MS {
                return true;
            }
            rec.suppressed_until_ms = None;
        }
        false
    }

    pub fn prune(&mut self, now_ms: u64) {
        self.records.retain(|_, rec| {
            let still_suppressed = rec.suppressed_until_ms.is_some_and(|u| {
                now_ms < u && u.saturating_sub(now_ms) <= BLE_ROUTE_SUPPRESSION_WINDOW_MS
            });
            let still_fresh = now_ms.abs_diff(rec.last_touched_ms) < BLE_ROUTE_PRUNE_AGE_MS;
            still_suppressed || still_fresh
        });
    }

    pub fn clear(&mut self) {
        self.records.clear();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BleRouteForwardDecision {
    DeliverLocal,
    ForwardTo { next_hop: [u8; 8], next_ttl: u8 },
    Drop,
}

/// 6-step source-route forwarding policy matching iOS `BLERouteForwarder`:
/// 1. Link-local types never forward.
/// 2. If `recipient_id == my_peer_id`, deliver locally.
/// 3. Forwarding requires `ttl > 1` and a non-empty valid `route` without duplicate hops.
/// 4. Locate `my_peer_id` inside `route`.
/// 5. Determine `next_hop` = `route[idx + 1]` if present, else `recipient_id`.
/// 6. Forward iff `next_hop != my_peer_id` and `next_hop` is in `connected_peers`, else `Drop`.
pub fn evaluate_ble_route_forwarding(
    msg_type: MessageType,
    route: &[[u8; 8]],
    my_peer_id: [u8; 8],
    recipient_id: Option<[u8; 8]>,
    ttl: u8,
    connected_peers: &[[u8; 8]],
) -> BleRouteForwardDecision {
    if recipient_id == Some(my_peer_id) {
        return BleRouteForwardDecision::DeliverLocal;
    }
    if matches!(msg_type, MessageType::RequestSync | MessageType::AnnounceV2) || ttl <= 1 {
        return BleRouteForwardDecision::Drop;
    }
    if route.is_empty() {
        return BleRouteForwardDecision::Drop;
    }
    // Reject cyclic duplicate hops.
    for i in 0..route.len() {
        for j in (i + 1)..route.len() {
            if route[i] == route[j] {
                return BleRouteForwardDecision::Drop;
            }
        }
    }
    let Some(my_pos) = route.iter().position(|h| *h == my_peer_id) else {
        return BleRouteForwardDecision::Drop;
    };
    let next_hop = if my_pos + 1 < route.len() {
        route[my_pos + 1]
    } else {
        match recipient_id {
            Some(rec) => rec,
            None => return BleRouteForwardDecision::Drop,
        }
    };
    if next_hop == my_peer_id || !connected_peers.contains(&next_hop) {
        return BleRouteForwardDecision::Drop;
    }
    BleRouteForwardDecision::ForwardTo {
        next_hop,
        next_ttl: ttl - 1,
    }
}

// ---------------------------------------------------------------------------
// 7. BLE Noise Session Pending Queues (100 msgs / 24h, 128 typed payloads)
// ---------------------------------------------------------------------------

pub const BLE_PENDING_PRIVATE_MSG_CAP_PER_PEER: usize = 100;
pub const BLE_PENDING_PRIVATE_MSG_TTL_MS: u64 = 86_400_000;
pub const BLE_PENDING_TYPED_PAYLOAD_CAP_PER_PEER: usize = 128;

pub const NOISE_PAYLOAD_NOSTR_ROUTE_EXCHANGE: u8 = 0x22;
pub const NOISE_PAYLOAD_TRIBAND_UWB_HANDSHAKE: u8 = 0x23;
pub const NOISE_PAYLOAD_TRIBAND_WIFI_OFFER: u8 = 0x24;
pub const NOISE_PAYLOAD_TRIBAND_WIFI_ACCEPT: u8 = 0x25;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBlePrivateMessage {
    pub message_id: String,
    pub payload: Vec<u8>,
    pub queued_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBleTypedPayload {
    pub payload_type: u8,
    pub transfer_id: Option<String>,
    pub payload: Vec<u8>,
    pub queued_at_ms: u64,
}

fn normalize_ble_peer_key(peer_id: &str) -> String {
    peer_id
        .strip_prefix("noise:")
        .unwrap_or(peer_id)
        .to_ascii_lowercase()
}

#[derive(Debug, Clone, Default)]
pub struct BleNoiseSessionQueues {
    private_messages: HashMap<String, VecDeque<PendingBlePrivateMessage>>,
    typed_payloads: HashMap<String, VecDeque<PendingBleTypedPayload>>,
}

impl BleNoiseSessionQueues {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue_private_message(
        &mut self,
        peer_id: &str,
        msg: PendingBlePrivateMessage,
        now_ms: u64,
    ) {
        let key = normalize_ble_peer_key(peer_id);
        let q = self.private_messages.entry(key).or_default();
        while let Some(front) = q.front() {
            if now_ms.saturating_sub(front.queued_at_ms) >= BLE_PENDING_PRIVATE_MSG_TTL_MS {
                q.pop_front();
            } else {
                break;
            }
        }
        while q.len() >= BLE_PENDING_PRIVATE_MSG_CAP_PER_PEER {
            q.pop_front();
        }
        q.push_back(msg);
    }

    pub fn drain_private_messages(
        &mut self,
        peer_id: &str,
        now_ms: u64,
    ) -> Vec<PendingBlePrivateMessage> {
        let key = normalize_ble_peer_key(peer_id);
        let Some(q) = self.private_messages.remove(&key) else {
            return Vec::new();
        };
        q.into_iter()
            .filter(|m| now_ms.saturating_sub(m.queued_at_ms) < BLE_PENDING_PRIVATE_MSG_TTL_MS)
            .collect()
    }

    /// Enqueues a typed Noise payload (cap 128 per peer), evicting non-media (`transfer_id == None`)
    /// items BEFORE evicting media transfers!
    pub fn enqueue_typed_payload(&mut self, peer_id: &str, item: PendingBleTypedPayload) {
        let key = normalize_ble_peer_key(peer_id);
        let q = self.typed_payloads.entry(key).or_default();
        while q.len() >= BLE_PENDING_TYPED_PAYLOAD_CAP_PER_PEER {
            if let Some(non_media_pos) = q.iter().position(|p| p.transfer_id.is_none()) {
                q.remove(non_media_pos);
            } else {
                q.pop_front();
            }
        }
        q.push_back(item);
    }

    pub fn drain_typed_payloads(&mut self, peer_id: &str) -> Vec<PendingBleTypedPayload> {
        let key = normalize_ble_peer_key(peer_id);
        self.typed_payloads
            .remove(&key)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default()
    }

    /// Discards queued `0x22` Nostr route-exchange payloads for `peer_id`.
    pub fn discard_nostr_route_exchanges(&mut self, peer_id: &str) -> usize {
        let key = normalize_ble_peer_key(peer_id);
        let Some(q) = self.typed_payloads.get_mut(&key) else {
            return 0;
        };
        let before = q.len();
        q.retain(|p| p.payload_type != NOISE_PAYLOAD_NOSTR_ROUTE_EXCHANGE);
        before.saturating_sub(q.len())
    }

    /// Discards queued triband payloads (`0x23`, `0x24`, `0x25`) for `peer_id`.
    pub fn remove_triband_payloads(&mut self, peer_id: &str) -> usize {
        let key = normalize_ble_peer_key(peer_id);
        let Some(q) = self.typed_payloads.get_mut(&key) else {
            return 0;
        };
        let before = q.len();
        q.retain(|p| {
            !matches!(
                p.payload_type,
                NOISE_PAYLOAD_TRIBAND_UWB_HANDSHAKE
                    | NOISE_PAYLOAD_TRIBAND_WIFI_OFFER
                    | NOISE_PAYLOAD_TRIBAND_WIFI_ACCEPT
            )
        });
        before.saturating_sub(q.len())
    }

    pub fn clear_peer(&mut self, peer_id: &str) {
        let key = normalize_ble_peer_key(peer_id);
        self.private_messages.remove(&key);
        self.typed_payloads.remove(&key);
    }

    pub fn clear(&mut self) {
        self.private_messages.clear();
        self.typed_payloads.clear();
    }
}

// ---------------------------------------------------------------------------
// 8. Private Media Receipt Store v2 (4096 accepted + 4096 tombstones, 7d TTL)
// ---------------------------------------------------------------------------

pub const BLE_MEDIA_RECEIPT_MAX_ACCEPTED: usize = 4_096;
pub const BLE_MEDIA_RECEIPT_MAX_TOMBSTONES: usize = 4_096;
pub const BLE_MEDIA_RECEIPT_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1_000; // 7 days
pub const BLE_MEDIA_MAX_PATHS_PER_DELETION: usize = 2;

pub const SAFE_INCOMING_MEDIA_DIRS: [&str; 3] =
    ["voicenotes/incoming", "images/incoming", "files/incoming"];

/// Validates that a relative media file path resides strictly inside one of the 3 safe incoming
/// directories with no traversal segments (`..`, leading `/`, `\`, NUL).
pub fn is_safe_incoming_media_path(rel_path: &str) -> bool {
    if rel_path.is_empty() || rel_path.contains('\0') || rel_path.contains('\\') {
        return false;
    }
    if rel_path.starts_with('/') {
        return false;
    }
    for dir in SAFE_INCOMING_MEDIA_DIRS {
        if let Some(rest) = rel_path.strip_prefix(dir).and_then(|s| s.strip_prefix('/')) {
            if rest.is_empty() || rest.contains('/') || rest == "." || rest == ".." {
                return false;
            }
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedMediaReceipt {
    pub message_id: String,
    pub relative_path: String,
    pub accepted_at_ms: u64,
    pub file_exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TombstoneMediaReceipt {
    pub message_id: String,
    pub deleted_at_ms: u64,
    pub pending_unlink_paths: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaReceiptLookup {
    Unknown,
    Accepted,
    Tombstoned,
    Quarantined,
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct BlePrivateMediaReceiptStore {
    unavailable: bool,
    accepted: HashMap<String, AcceptedMediaReceipt>,
    tombstones: HashMap<String, TombstoneMediaReceipt>,
    quarantined_ids: HashSet<String>,
}

impl Default for BlePrivateMediaReceiptStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BlePrivateMediaReceiptStore {
    pub fn new() -> Self {
        Self {
            unavailable: false,
            accepted: HashMap::new(),
            tombstones: HashMap::new(),
            quarantined_ids: HashSet::new(),
        }
    }

    /// Marks the ledger fail-closed unavailable (e.g. after corrupted disk snapshot load).
    pub fn mark_unavailable(&mut self) {
        self.unavailable = true;
    }

    pub fn is_unavailable(&self) -> bool {
        self.unavailable
    }

    pub fn lookup(&self, message_id: &str) -> MediaReceiptLookup {
        if self.unavailable {
            return MediaReceiptLookup::Unavailable;
        }
        if self.quarantined_ids.contains(message_id) {
            return MediaReceiptLookup::Quarantined;
        }
        if self.tombstones.contains_key(message_id) {
            return MediaReceiptLookup::Tombstoned;
        }
        if self.accepted.contains_key(message_id) {
            return MediaReceiptLookup::Accepted;
        }
        MediaReceiptLookup::Unknown
    }

    pub fn record_accepted(
        &mut self,
        message_id: String,
        relative_path: String,
        now_ms: u64,
    ) -> bool {
        if self.unavailable
            || message_id.is_empty()
            || !is_safe_incoming_media_path(&relative_path)
            || self.tombstones.contains_key(&message_id)
            || self.quarantined_ids.contains(&message_id)
        {
            return false;
        }
        self.accepted.insert(
            message_id.clone(),
            AcceptedMediaReceipt {
                message_id,
                relative_path,
                accepted_at_ms: now_ms,
                file_exists: true,
            },
        );
        self.trim_accepted(now_ms);
        true
    }

    /// Marks a media receipt deleted, recording up to `2` safe incoming paths for atomic unlink retry.
    pub fn mark_deleted(
        &mut self,
        message_id: String,
        paths_to_unlink: Vec<String>,
        now_ms: u64,
    ) -> bool {
        if self.unavailable || message_id.is_empty() {
            return false;
        }
        self.accepted.remove(&message_id);
        let safe_paths: Vec<String> = paths_to_unlink
            .into_iter()
            .filter(|p| is_safe_incoming_media_path(p))
            .collect();
        if let Some(existing) = self.tombstones.get_mut(&message_id) {
            existing.deleted_at_ms = existing.deleted_at_ms.max(now_ms);
            for path in safe_paths {
                if !existing.pending_unlink_paths.contains(&path)
                    && existing.pending_unlink_paths.len() < BLE_MEDIA_MAX_PATHS_PER_DELETION
                {
                    existing.pending_unlink_paths.push(path);
                }
            }
        } else {
            let mut deduped = Vec::new();
            for path in safe_paths {
                if !deduped.contains(&path) && deduped.len() < BLE_MEDIA_MAX_PATHS_PER_DELETION {
                    deduped.push(path);
                }
            }
            self.tombstones.insert(
                message_id.clone(),
                TombstoneMediaReceipt {
                    message_id,
                    deleted_at_ms: now_ms,
                    pending_unlink_paths: deduped,
                },
            );
        }
        self.trim_tombstones(now_ms);
        true
    }

    /// Marks a path successfully unlinked on disk, clearing it from the tombstone's retry queue.
    pub fn confirm_path_unlinked(&mut self, message_id: &str, relative_path: &str) {
        if let Some(tomb) = self.tombstones.get_mut(message_id) {
            tomb.pending_unlink_paths.retain(|p| p != relative_path);
        }
    }

    pub fn pending_unlink_items(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for tomb in self.tombstones.values() {
            for p in &tomb.pending_unlink_paths {
                out.push((tomb.message_id.clone(), p.clone()));
            }
        }
        compact_sort_unstable_by(&mut out, |a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        out
    }

    pub fn quarantine_id(&mut self, message_id: String) {
        if !message_id.is_empty() {
            self.quarantined_ids.insert(message_id);
        }
    }

    pub fn set_accepted_file_exists(&mut self, message_id: &str, exists: bool) {
        if let Some(rec) = self.accepted.get_mut(message_id) {
            rec.file_exists = exists;
        }
    }

    /// Prunes entries older than 7 days, NEVER pruning accepted entries with `file_exists == true`
    /// OR tombstones with non-empty `pending_unlink_paths`!
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let before = self.accepted.len() + self.tombstones.len();
        self.accepted.retain(|_, r| {
            r.file_exists || now_ms.saturating_sub(r.accepted_at_ms) < BLE_MEDIA_RECEIPT_TTL_MS
        });
        self.tombstones.retain(|_, t| {
            !t.pending_unlink_paths.is_empty()
                || now_ms.saturating_sub(t.deleted_at_ms) < BLE_MEDIA_RECEIPT_TTL_MS
        });
        before.saturating_sub(self.accepted.len() + self.tombstones.len())
    }

    fn trim_accepted(&mut self, now_ms: u64) {
        self.prune_expired(now_ms);
        while self.accepted.len() > BLE_MEDIA_RECEIPT_MAX_ACCEPTED {
            let victim = self
                .accepted
                .iter()
                .filter(|(_, r)| !r.file_exists)
                .min_by_key(|(k, r)| (r.accepted_at_ms, k.as_str()))
                .or_else(|| {
                    self.accepted
                        .iter()
                        .min_by_key(|(k, r)| (r.accepted_at_ms, k.as_str()))
                })
                .map(|(k, _)| k.clone());
            let Some(k) = victim else { break };
            self.accepted.remove(&k);
        }
    }

    fn trim_tombstones(&mut self, now_ms: u64) {
        self.prune_expired(now_ms);
        while self.tombstones.len() > BLE_MEDIA_RECEIPT_MAX_TOMBSTONES {
            let victim = self
                .tombstones
                .iter()
                .filter(|(_, t)| t.pending_unlink_paths.is_empty())
                .min_by_key(|(k, t)| (t.deleted_at_ms, k.as_str()))
                .or_else(|| {
                    self.tombstones
                        .iter()
                        .min_by_key(|(k, t)| (t.deleted_at_ms, k.as_str()))
                })
                .map(|(k, _)| k.clone());
            let Some(k) = victim else { break };
            self.tombstones.remove(&k);
        }
    }

    pub fn accepted_count(&self) -> usize {
        self.accepted.len()
    }

    pub fn tombstone_count(&self) -> usize {
        self.tombstones.len()
    }
}

// ---------------------------------------------------------------------------
// 9. BLE Connection Scheduler (6 max central, 1 fringe, dynamic RSSI, scoring)
// ---------------------------------------------------------------------------

pub const BLE_MAX_CENTRAL_CONNECTIONS: usize = 6;
pub const BLE_RESERVED_FRINGE_SLOTS: usize = 1;
pub const BLE_FRINGE_RSSI_MIN: i32 = -95;
pub const BLE_FRINGE_RSSI_MAX: i32 = -85;
pub const BLE_CONNECT_RATE_LIMIT_MS: u64 = 500;
pub const BLE_MAX_CANDIDATES: usize = 100;
pub const BLE_PROTECTED_FRINGE_CANDIDATES: usize = 8;
pub const BLE_MAX_FAILURE_ENTRIES: usize = 512;
pub const BLE_ISOLATED_RELAX_AFTER_MS: u64 = 30_000;
pub const BLE_CONNECT_COOLDOWN_LADDER_MS: [u64; 4] = [2_000, 3_000, 15_000, 30_000];

/// Dynamic RSSI acceptance threshold:
/// - 0 connected & isolated >= 30s: `-100`
/// - 0 connected (< 30s): `-95`
/// - 1..=2 connected: `-90`
/// - >= 3 connected: `-85`
pub const fn ble_dynamic_rssi_threshold(connected_count: usize, isolated_for_ms: u64) -> i32 {
    if connected_count == 0 {
        if isolated_for_ms >= BLE_ISOLATED_RELAX_AFTER_MS {
            -100
        } else {
            -95
        }
    } else if connected_count <= 2 {
        -90
    } else {
        -85
    }
}

pub const fn ble_is_fringe_rssi(rssi: i32) -> bool {
    rssi >= BLE_FRINGE_RSSI_MIN && rssi <= BLE_FRINGE_RSSI_MAX
}

pub const fn ble_failure_cooldown_ms(failure_count: u32) -> u64 {
    if failure_count == 0 {
        return 0;
    }
    let idx = (failure_count as usize).saturating_sub(1);
    if idx < BLE_CONNECT_COOLDOWN_LADDER_MS.len() {
        BLE_CONNECT_COOLDOWN_LADDER_MS[idx]
    } else {
        BLE_CONNECT_COOLDOWN_LADDER_MS[BLE_CONNECT_COOLDOWN_LADDER_MS.len() - 1]
    }
}

/// Candidate priority score matching iOS `BLEConnectionScheduler`:
/// `(connectable ? 1000 : 0) + (rssi + 100) * 2 - age_secs * 10 - min(20, 1 << min(4, failures)) - (recent_timeout ? 10 : 0)`
pub const fn ble_candidate_score(
    connectable: bool,
    rssi: i32,
    age_secs: i64,
    failures: u32,
    recent_timeout: bool,
) -> i64 {
    let conn_bonus: i64 = if connectable { 1_000 } else { 0 };
    let rssi_term: i64 = (rssi as i64 + 100).saturating_mul(2);
    let age_pen: i64 = if age_secs > 0 {
        age_secs.saturating_mul(10)
    } else {
        0
    };
    let shift = if failures > 4 { 4 } else { failures };
    let raw_fail_pen: i64 = if failures == 0 { 0 } else { 1i64 << shift };
    let fail_pen: i64 = if raw_fail_pen > 20 { 20 } else { raw_fail_pen };
    let timeout_pen: i64 = if recent_timeout { 10 } else { 0 };
    conn_bonus
        .saturating_add(rssi_term)
        .saturating_sub(age_pen)
        .saturating_sub(fail_pen)
        .saturating_sub(timeout_pen)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleConnectCandidate {
    pub peripheral_id: String,
    pub rssi: i32,
    pub connectable: bool,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, Default)]
struct BleFailureRecord {
    failures: u32,
    cooldown_until_ms: u64,
    recent_timeout: bool,
    last_failed_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct BleConnectionScheduler {
    candidates: HashMap<String, BleConnectCandidate>,
    failures: HashMap<String, BleFailureRecord>,
    last_connect_attempt_ms: Option<u64>,
}

impl BleConnectionScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe_candidate(&mut self, cand: BleConnectCandidate) {
        self.candidates.insert(cand.peripheral_id.clone(), cand);
        while self.candidates.len() > BLE_MAX_CANDIDATES {
            let fringe_count = self
                .candidates
                .values()
                .filter(|c| ble_is_fringe_rssi(c.rssi))
                .count();
            let protect_fringe = fringe_count <= BLE_PROTECTED_FRINGE_CANDIDATES;
            let victim = self
                .candidates
                .iter()
                .filter(|(_, c)| !(protect_fringe && ble_is_fringe_rssi(c.rssi)))
                .min_by_key(|(id, c)| (c.last_seen_ms, c.rssi, id.as_str()))
                .or_else(|| {
                    self.candidates
                        .iter()
                        .min_by_key(|(id, c)| (c.last_seen_ms, c.rssi, id.as_str()))
                })
                .map(|(id, _)| id.clone());
            let Some(v) = victim else { break };
            self.candidates.remove(&v);
        }
    }

    pub fn record_failure(&mut self, peripheral_id: &str, timed_out: bool, now_ms: u64) {
        let entry = self.failures.entry(peripheral_id.to_owned()).or_default();
        entry.failures = entry.failures.saturating_add(1);
        entry.recent_timeout = timed_out;
        entry.last_failed_ms = now_ms;
        entry.cooldown_until_ms = now_ms.saturating_add(ble_failure_cooldown_ms(entry.failures));

        while self.failures.len() > BLE_MAX_FAILURE_ENTRIES {
            let victim = self
                .failures
                .iter()
                .min_by_key(|(id, f)| (f.last_failed_ms, id.as_str()))
                .map(|(id, _)| id.clone());
            let Some(v) = victim else { break };
            self.failures.remove(&v);
        }
    }

    pub fn record_success(&mut self, peripheral_id: &str) {
        self.failures.remove(peripheral_id);
        self.candidates.remove(peripheral_id);
    }

    /// Picks the highest-scoring eligible candidate respecting rate limit (500ms), 6-slot max
    /// central cap + 1 reserved fringe slot, dynamic RSSI threshold, and failure cooldowns.
    pub fn pick_next_to_connect(
        &mut self,
        active_central_count: usize,
        active_fringe_count: usize,
        isolated_for_ms: u64,
        now_ms: u64,
    ) -> Option<BleConnectCandidate> {
        if active_central_count >= BLE_MAX_CENTRAL_CONNECTIONS {
            return None;
        }
        if let Some(last) = self.last_connect_attempt_ms {
            if now_ms < last {
                self.last_connect_attempt_ms = None;
            } else if now_ms - last < BLE_CONNECT_RATE_LIMIT_MS {
                return None;
            }
        }
        let max_cooldown_ms = BLE_CONNECT_COOLDOWN_LADDER_MS.last().copied().unwrap_or(0);
        let non_fringe_cap = BLE_MAX_CENTRAL_CONNECTIONS - BLE_RESERVED_FRINGE_SLOTS;
        let active_non_fringe = active_central_count.saturating_sub(active_fringe_count);
        let must_be_fringe = active_non_fringe >= non_fringe_cap;
        let min_rssi = ble_dynamic_rssi_threshold(active_central_count, isolated_for_ms);

        let mut best: Option<(i64, String)> = None;
        for (id, cand) in &self.candidates {
            if cand.rssi < min_rssi {
                continue;
            }
            if must_be_fringe && !ble_is_fringe_rssi(cand.rssi) {
                continue;
            }
            let (fail_count, recent_to) = match self.failures.get(id) {
                Some(f)
                    if now_ms < f.cooldown_until_ms
                        && f.cooldown_until_ms.saturating_sub(now_ms) <= max_cooldown_ms =>
                {
                    continue
                }
                Some(f) => (f.failures, f.recent_timeout),
                None => (0, false),
            };
            let age_secs = (now_ms.saturating_sub(cand.last_seen_ms) / 1_000) as i64;
            let score =
                ble_candidate_score(cand.connectable, cand.rssi, age_secs, fail_count, recent_to);
            match &best {
                None => best = Some((score, id.clone())),
                Some((bs, bid)) if score > *bs || (score == *bs && id < bid) => {
                    best = Some((score, id.clone()));
                }
                _ => {}
            }
        }

        let (_, chosen_id) = best?;
        self.last_connect_attempt_ms = Some(now_ms);
        self.candidates.remove(&chosen_id)
    }

    pub fn candidate_count(&self) -> usize {
        self.candidates.len()
    }

    pub fn clear(&mut self) {
        self.candidates.clear();
        self.failures.clear();
        self.last_connect_attempt_ms = None;
    }
}

// ---------------------------------------------------------------------------
// 10. BLE Redundant Link Retirement Policy (matches BLEConnectionManager)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlePeerLinkSnapshot {
    pub uuid: String,
    pub is_writable: bool,
    pub is_bound: bool,
    pub is_connected: bool,
    pub last_connected_at_ms: u64,
    pub bound_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleRedundantLinkDecision {
    pub kept_uuid: Option<String>,
    pub retire_uuids: Vec<String>,
    pub deferred: bool,
}

/// Evaluates duplicate peripheral links for the same peer:
/// - Defers retirement if the newest connected link is still mid-discovery (not yet writable)
///   while an older writable link exists.
/// - Prefers writable > bound > anchor (`ingress_uuid` > most recently bound > lexical min UUID)
///   > newest `last_connected_at_ms`.
pub fn select_redundant_links_to_retire(
    links: &[BlePeerLinkSnapshot],
    ingress_uuid: Option<&str>,
) -> BleRedundantLinkDecision {
    if links.len() <= 1 {
        return BleRedundantLinkDecision {
            kept_uuid: links.first().map(|l| l.uuid.clone()),
            retire_uuids: Vec::new(),
            deferred: false,
        };
    }

    // Mid-discovery deferral: newest connected link has no writable characteristic yet.
    if let Some(newest_conn) = links
        .iter()
        .filter(|l| l.is_connected)
        .max_by_key(|l| l.last_connected_at_ms)
    {
        if !newest_conn.is_writable && links.iter().any(|l| l.is_writable) {
            return BleRedundantLinkDecision {
                kept_uuid: None,
                retire_uuids: Vec::new(),
                deferred: true,
            };
        }
    }

    let mut ranked: Vec<&BlePeerLinkSnapshot> = links.iter().collect();
    compact_sort_unstable_by(&mut ranked, |a, b| {
        let a_ingress = ingress_uuid == Some(a.uuid.as_str());
        let b_ingress = ingress_uuid == Some(b.uuid.as_str());
        b.is_writable
            .cmp(&a.is_writable)
            .then_with(|| b.is_bound.cmp(&a.is_bound))
            .then_with(|| b_ingress.cmp(&a_ingress))
            .then_with(|| b.bound_at_ms.cmp(&a.bound_at_ms))
            .then_with(|| b.last_connected_at_ms.cmp(&a.last_connected_at_ms))
            .then_with(|| a.uuid.cmp(&b.uuid))
    });

    let kept = ranked[0].uuid.clone();
    let retire = ranked[1..].iter().map(|l| l.uuid.clone()).collect();
    BleRedundantLinkDecision {
        kept_uuid: Some(kept),
        retire_uuids: retire,
        deferred: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_fanout_transfer_scheduler_and_relay_priority() {
        // 1. Ping tracker: single-use probe + physical-link 5/10s rate limit.
        let mut ping = BleMeshPingTracker::new();
        ping.record_probe([1; 8], "peerA".into(), 1_000);
        assert_eq!(ping.match_pong([1; 8], "peerB", 1_100), None);
        assert_eq!(ping.match_pong([1; 8], "PEERA", 1_120), Some(120));
        assert_eq!(ping.match_pong([1; 8], "peerA", 1_130), None); // single-use

        let link = BleIngressLinkId::Peripheral("uuid-1".into());
        for i in 0..BLE_PING_RATE_LIMIT_MAX {
            assert!(ping.allow_inbound_ping(&link, 2_000 + i as u64));
        }
        assert!(!ping.allow_inbound_ping(&link, 2_050));
        assert!(ping.allow_inbound_ping(&link, 2_000 + BLE_PING_RATE_WINDOW_MS));

        // 2. Fanout selector: directed bound-excluded NEVER floods; duplicate links collapse.
        let links = vec![
            BleLinkTarget {
                link_id: "p1".into(),
                peer_id: Some("peer1".into()),
                is_peripheral: true,
                is_writable: true,
            },
            BleLinkTarget {
                link_id: "c1".into(),
                peer_id: Some("peer1".into()),
                is_peripheral: false,
                is_writable: true,
            },
            BleLinkTarget {
                link_id: "p2".into(),
                peer_id: Some("peer2".into()),
                is_peripheral: true,
                is_writable: true,
            },
            BleLinkTarget {
                link_id: "p3".into(),
                peer_id: Some("peer3".into()),
                is_peripheral: true,
                is_writable: true,
            },
            BleLinkTarget {
                link_id: "p4".into(),
                peer_id: Some("peer4".into()),
                is_peripheral: true,
                is_writable: true,
            },
        ];
        // Directed to peer2, but p2 is excluded ingress link -> empty (NO flood!).
        assert!(select_ble_fanout_targets(
            &links,
            MessageType::NoiseEncrypted,
            "m1",
            Some("peer2"),
            Some("p2"),
            None
        )
        .is_empty());
        // Broadcast Fragment bypasses subset pruning -> collapses p1/c1 to p1, returns 4 links.
        let frag_targets =
            select_ble_fanout_targets(&links, MessageType::Fragment, "m2", None, None, None);
        assert_eq!(frag_targets.len(), 4);
        assert!(frag_targets.contains(&"p1".to_string()));
        assert!(!frag_targets.contains(&"c1".to_string()));
        // Broadcast Message on 4 peers -> subset k = min(4, bitlen(3)+1 = 3) = 3.
        let msg_targets =
            select_ble_fanout_targets(&links, MessageType::Message, "m3", None, None, None);
        assert_eq!(msg_targets.len(), 3);

        // 3. Outbound fragment transfer scheduler: HOL-safe + DirectLink rejects when busy.
        let mut sched = BleOutboundFragmentTransferScheduler::new();
        assert_eq!(
            sched.submit(BleOutboundTransferJob {
                job_id: 1,
                content_key: "k1".into(),
                transfer_id: None,
                audience: BleTransferAudience::DirectPeer("a".into())
            }),
            BleTransferSubmitOutcome::StartNow
        );
        // Same content_key covered by active -> dedup!
        assert_eq!(
            sched.submit(BleOutboundTransferJob {
                job_id: 2,
                content_key: "k1".into(),
                transfer_id: None,
                audience: BleTransferAudience::DirectPeer("a".into())
            }),
            BleTransferSubmitOutcome::Deduplicated
        );
        // DirectPeer("a") again with different key queues (audience blocked); DirectPeer("b") starts!
        assert_eq!(
            sched.submit(BleOutboundTransferJob {
                job_id: 3,
                content_key: "k2".into(),
                transfer_id: None,
                audience: BleTransferAudience::DirectPeer("a".into())
            }),
            BleTransferSubmitOutcome::Queued
        );
        assert_eq!(
            sched.submit(BleOutboundTransferJob {
                job_id: 4,
                content_key: "k3".into(),
                transfer_id: None,
                audience: BleTransferAudience::DirectPeer("b".into())
            }),
            BleTransferSubmitOutcome::StartNow
        );
        // Now full (2 active): DirectLink rejects immediately instead of queueing!
        assert_eq!(
            sched.submit(BleOutboundTransferJob {
                job_id: 5,
                content_key: "k4".into(),
                transfer_id: None,
                audience: BleTransferAudience::DirectLink("l1".into())
            }),
            BleTransferSubmitOutcome::RejectedDirectLinkBusy
        );
        // Queue DirectPeer("c") behind blocked DirectPeer("a"), then finish job 4 ("b") -> "c" skips blocked front "a"!
        assert_eq!(
            sched.submit(BleOutboundTransferJob {
                job_id: 6,
                content_key: "k5".into(),
                transfer_id: None,
                audience: BleTransferAudience::DirectPeer("c".into())
            }),
            BleTransferSubmitOutcome::Queued
        );
        let started = sched.finish(4);
        assert_eq!(started.len(), 1);
        assert_eq!(started[0].job_id, 6);

        // 4. Scheduled relay store: Low NEVER evicts High.
        let mut relays = BleScheduledRelayStore::with_capacity(2);
        assert!(relays.schedule("h1".into(), BleRelayPriority::High, 100, vec![1]));
        assert!(relays.schedule("h2".into(), BleRelayPriority::High, 200, vec![2]));
        assert!(!relays.schedule("l1".into(), BleRelayPriority::Low, 50, vec![3]));
        assert!(relays.schedule("h3".into(), BleRelayPriority::High, 150, vec![4]));
        assert_eq!(relays.len(), 2);
    }

    #[test]
    fn spool_routing_queues_media_receipts_connection_scheduler_and_redundant_links() {
        // 5. Directed relay spool byte budget & FIFO.
        let mut spool = BleDirectedRelaySpool::with_limits(4, 10, 60_000);
        let mk_pkt = |ts: u64, len: usize| BitchatPacket {
            version: 1,
            packet_type: MessageType::NoiseEncrypted.as_u8(),
            sender_id: vec![1; 8],
            recipient_id: Some(vec![2; 8]),
            timestamp: ts,
            payload: vec![0xAA; len],
            signature: None,
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };
        assert!(!spool.enqueue("p2".into(), mk_pkt(1, 11), 1_000)); // > 10B budget
        assert!(spool.enqueue("p2".into(), mk_pkt(1, 6), 1_000));
        assert!(spool.enqueue("p2".into(), mk_pkt(2, 6), 1_001)); // evicts first (FIFO)
        assert_eq!(spool.len(), 1);
        assert_eq!(spool.total_bytes(), 6);

        // 6. Source route failure cache + 6-step forwarder.
        let mut rc = BleSourceRouteFailureCache::new();
        rc.note_routed_send("peerX", 1_000);
        assert!(!rc.is_suppressed("peerX", 10_999));
        assert!(rc.is_suppressed("peerX", 11_000)); // promoted to 60s suppression!
        rc.note_inbound_activity("peerX", 12_000);
        assert!(rc.is_suppressed("peerX", 12_001)); // inbound activity does NOT lift active suppression!

        assert_eq!(
            evaluate_ble_route_forwarding(
                MessageType::NoiseEncrypted,
                &[[1; 8], [2; 8]],
                [1; 8],
                Some([3; 8]),
                4,
                &[[2; 8]],
            ),
            BleRouteForwardDecision::ForwardTo {
                next_hop: [2; 8],
                next_ttl: 3
            }
        );

        // 7. Noise session queues: typed payloads evict non-media before media + filter 0x22 & triband.
        let mut nq = BleNoiseSessionQueues::new();
        nq.enqueue_typed_payload(
            "noise:AABB",
            PendingBleTypedPayload {
                payload_type: NOISE_PAYLOAD_NOSTR_ROUTE_EXCHANGE,
                transfer_id: None,
                payload: vec![1],
                queued_at_ms: 1,
            },
        );
        nq.enqueue_typed_payload(
            "aabb",
            PendingBleTypedPayload {
                payload_type: NOISE_PAYLOAD_TRIBAND_WIFI_OFFER,
                transfer_id: Some("t1".into()),
                payload: vec![2],
                queued_at_ms: 2,
            },
        );
        assert_eq!(nq.discard_nostr_route_exchanges("aabb"), 1);
        assert_eq!(nq.remove_triband_payloads("aabb"), 1);

        // 8. Private media receipt store: safe dirs, never prunes live file or pending unlink.
        assert!(is_safe_incoming_media_path("images/incoming/photo.jpg"));
        assert!(!is_safe_incoming_media_path(
            "images/incoming/../secret.txt"
        ));
        let mut mrs = BlePrivateMediaReceiptStore::new();
        assert!(mrs.record_accepted("m1".into(), "files/incoming/a.bin".into(), 1_000));
        assert_eq!(mrs.prune_expired(1_000 + BLE_MEDIA_RECEIPT_TTL_MS + 100), 0); // file_exists == true!
        assert!(mrs.mark_deleted("m1".into(), vec!["files/incoming/a.bin".into()], 2_000));
        assert_eq!(mrs.prune_expired(2_000 + BLE_MEDIA_RECEIPT_TTL_MS + 100), 0); // pending_unlink non-empty!
        mrs.confirm_path_unlinked("m1", "files/incoming/a.bin");
        assert_eq!(mrs.prune_expired(2_000 + BLE_MEDIA_RECEIPT_TTL_MS + 100), 1);

        // 9. Connection scheduler: reserved fringe slot + rate limit + scoring.
        let mut cs = BleConnectionScheduler::new();
        cs.observe_candidate(BleConnectCandidate {
            peripheral_id: "strong".into(),
            rssi: -60,
            connectable: true,
            last_seen_ms: 1_000,
        });
        cs.observe_candidate(BleConnectCandidate {
            peripheral_id: "fringe".into(),
            rssi: -90,
            connectable: true,
            last_seen_ms: 1_000,
        });
        // At 5 active non-fringe connections (0 fringe), ONLY fringe slot remains!
        let picked = cs.pick_next_to_connect(5, 0, 0, 1_000);
        // Note: dynamic threshold at 5 connected is -85, so -90 is below -85; observe -85 fringe:
        assert!(picked.is_none());
        cs.observe_candidate(BleConnectCandidate {
            peripheral_id: "fringe85".into(),
            rssi: -85,
            connectable: true,
            last_seen_ms: 1_000,
        });
        let picked2 = cs.pick_next_to_connect(5, 0, 0, 1_000).unwrap();
        assert_eq!(picked2.peripheral_id, "fringe85");

        // 10. Redundant link retirement: mid-discovery deferral & ingress preference.
        let mid_disc = select_redundant_links_to_retire(
            &[
                BlePeerLinkSnapshot {
                    uuid: "old".into(),
                    is_writable: true,
                    is_bound: true,
                    is_connected: true,
                    last_connected_at_ms: 100,
                    bound_at_ms: 100,
                },
                BlePeerLinkSnapshot {
                    uuid: "new".into(),
                    is_writable: false,
                    is_bound: false,
                    is_connected: true,
                    last_connected_at_ms: 200,
                    bound_at_ms: 0,
                },
            ],
            None,
        );
        assert!(mid_disc.deferred);
        let ready = select_redundant_links_to_retire(
            &[
                BlePeerLinkSnapshot {
                    uuid: "a".into(),
                    is_writable: true,
                    is_bound: true,
                    is_connected: true,
                    last_connected_at_ms: 100,
                    bound_at_ms: 100,
                },
                BlePeerLinkSnapshot {
                    uuid: "b".into(),
                    is_writable: true,
                    is_bound: true,
                    is_connected: true,
                    last_connected_at_ms: 200,
                    bound_at_ms: 90,
                },
            ],
            Some("a"),
        );
        assert_eq!(ready.kept_uuid.as_deref(), Some("a"));
        assert_eq!(ready.retire_uuids, vec!["b".to_string()]);
    }
}
