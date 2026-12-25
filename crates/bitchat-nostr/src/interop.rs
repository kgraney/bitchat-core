//! Sans-I/O Nostr event LRU deduplicator, peer interop state & storage JSON codec,
//! kind-10050 DM relay list resolver state machine, and publish retry backoff.
//!
//! Shared across Android (`NostrEventDeduplicator.kt`, `NostrPeerInteropStore.kt`,
//! `DmRelayListResolver.kt`, `DmRelayListRetry.kt`) and iOS.

use std::collections::{HashMap, HashSet, VecDeque};

use serde_json::{Map, Value};

use crate::event::NostrEvent;
use crate::protocol::parse_dm_relay_list;
use crate::relays::normalize_relay_url;

// --- Constants ---

pub const DEFAULT_EVENT_DEDUP_CAPACITY: usize = 10_000;

pub const INTEROP_MAX_TRACKED_PEERS: usize = 1_024;
pub const INTEROP_MAX_RELAYS_PER_PEER: usize = 8;
pub const INTEROP_OWN_OUTGOING_RUMOR_RETENTION_SECS: i64 = 72 * 60 * 60;
pub const INTEROP_MAX_OWN_OUTGOING_RUMORS: usize = 4_096;
pub const INTEROP_STORAGE_VERSION: i64 = 1;

pub const DM_RELAY_RETRY_DEFAULT_INITIAL_MS: u64 = 30_000;
pub const DM_RELAY_RETRY_DEFAULT_MAX_MS: u64 = 15 * 60_000;

pub const DM_RESOLVER_DEFAULT_QUERY_COOLDOWN_MS: u64 = 10 * 60 * 1_000;
/// Wait before repeating a lookup that found no relay list. Doubles with each further failure, up
/// to the full query cooldown.
pub const DM_RESOLVER_UNRESOLVED_RETRY_MS: u64 = 20_000;
pub const DM_RESOLVER_MAX_TRACKED_PUBKEYS: usize = 1_024;
pub const DM_RESOLVER_MAX_CONCURRENT_LOOKUPS: usize = 8;
pub const DM_RESOLVER_MAX_PENDING_LOOKUPS: usize = 128;

// ---------------------------------------------------------------------------
// 1. O(1) Index-Backed LRU Nostr Event Deduplicator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LruNode {
    key: String,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Statistics snapshot for [`NostrEventDeduplicator`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NostrDeduplicationStats {
    pub capacity: usize,
    pub current_size: usize,
    pub total_checks: u64,
    pub duplicate_count: u64,
    pub eviction_count: u64,
    pub hit_rate: f64,
}

/// Memory-bounded O(1) LRU deduplicator for Nostr event IDs with exact counters.
#[derive(Debug, Clone)]
pub struct NostrEventDeduplicator {
    capacity: usize,
    nodes: Vec<Option<LruNode>>,
    free_slots: Vec<usize>,
    index_by_id: HashMap<String, usize>,
    head: Option<usize>,
    tail: Option<usize>,
    total_checks: u64,
    duplicate_count: u64,
    eviction_count: u64,
}

impl Default for NostrEventDeduplicator {
    fn default() -> Self {
        Self::new(DEFAULT_EVENT_DEDUP_CAPACITY)
    }
}

impl NostrEventDeduplicator {
    pub fn new(max_capacity: usize) -> Self {
        let cap = max_capacity.max(1);
        Self {
            capacity: cap,
            nodes: Vec::new(),
            free_slots: Vec::new(),
            index_by_id: HashMap::with_capacity(cap.min(256)),
            head: None,
            tail: None,
            total_checks: 0,
            duplicate_count: 0,
            eviction_count: 0,
        }
    }

    /// Checks whether `event_id` was already seen and records it as most-recently-used.
    /// Returns `true` if duplicate, `false` if newly observed.
    pub fn is_duplicate(&mut self, event_id: &str) -> bool {
        self.total_checks = self.total_checks.saturating_add(1);
        if let Some(&idx) = self.index_by_id.get(event_id) {
            self.move_to_front(idx);
            self.duplicate_count = self.duplicate_count.saturating_add(1);
            return true;
        }
        self.insert_front(event_id.to_owned());
        while self.index_by_id.len() > self.capacity {
            if self.evict_tail() {
                self.eviction_count = self.eviction_count.saturating_add(1);
            } else {
                break;
            }
        }
        false
    }

    /// Forgets `event_id` so it is treated as new next time. Returns whether it was tracked.
    pub fn forget(&mut self, event_id: &str) -> bool {
        let Some(&idx) = self.index_by_id.get(event_id) else {
            return false;
        };
        self.move_to_front(idx);
        let Some(node) = self.nodes[idx].take() else {
            return false;
        };
        self.free_slots.push(idx);
        self.index_by_id.remove(event_id);
        self.head = node.next;
        match node.next.and_then(|n| self.nodes[n].as_mut()) {
            Some(new_head) => new_head.prev = None,
            None => self.tail = None,
        }
        true
    }

    pub fn contains(&self, event_id: &str) -> bool {
        self.index_by_id.contains_key(event_id)
    }

    pub fn len(&self) -> usize {
        self.index_by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index_by_id.is_empty()
    }

    pub fn clear(&mut self) {
        self.nodes.clear();
        self.free_slots.clear();
        self.index_by_id.clear();
        self.head = None;
        self.tail = None;
        self.total_checks = 0;
        self.duplicate_count = 0;
        self.eviction_count = 0;
    }

    pub fn stats(&self) -> NostrDeduplicationStats {
        let hit_rate = if self.total_checks > 0 {
            (self.duplicate_count as f64) / (self.total_checks as f64)
        } else {
            0.0
        };
        NostrDeduplicationStats {
            capacity: self.capacity,
            current_size: self.index_by_id.len(),
            total_checks: self.total_checks,
            duplicate_count: self.duplicate_count,
            eviction_count: self.eviction_count,
            hit_rate,
        }
    }

    fn insert_front(&mut self, key: String) {
        let old_head = self.head;
        let node = LruNode {
            key: key.clone(),
            prev: None,
            next: old_head,
        };
        let idx = if let Some(slot) = self.free_slots.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        };
        if let Some(h) = old_head {
            if let Some(ref mut h_node) = self.nodes[h] {
                h_node.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
        self.index_by_id.insert(key, idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        let (prev, next) = match self.nodes[idx] {
            Some(ref n) => (n.prev, n.next),
            None => return,
        };
        if let Some(p) = prev {
            if let Some(ref mut pn) = self.nodes[p] {
                pn.next = next;
            }
        }
        if let Some(n) = next {
            if let Some(ref mut nn) = self.nodes[n] {
                nn.prev = prev;
            }
        } else {
            self.tail = prev;
        }
        let old_head = self.head;
        if let Some(h) = old_head {
            if let Some(ref mut hn) = self.nodes[h] {
                hn.prev = Some(idx);
            }
        }
        if let Some(ref mut cur) = self.nodes[idx] {
            cur.prev = None;
            cur.next = old_head;
        }
        self.head = Some(idx);
        if self.tail.is_none() {
            self.tail = Some(idx);
        }
    }

    fn evict_tail(&mut self) -> bool {
        let Some(t) = self.tail else {
            return false;
        };
        let Some(node) = self.nodes[t].take() else {
            return false;
        };
        self.free_slots.push(t);
        self.index_by_id.remove(&node.key);
        self.tail = node.prev;
        if let Some(new_tail) = self.tail {
            if let Some(ref mut nt) = self.nodes[new_tail] {
                nt.next = None;
            }
        } else {
            self.head = None;
        }
        true
    }
}

// ---------------------------------------------------------------------------
// 2. Bounded Insertion-Ordered Map Helper & Hex-64 Normalization
// ---------------------------------------------------------------------------

fn normalize_hex64(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

#[derive(Debug, Clone)]
struct BoundedOrderedMap<V> {
    capacity: usize,
    entries: HashMap<String, V>,
    order: VecDeque<String>,
}

impl<V> BoundedOrderedMap<V> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, key: &str) -> Option<&V> {
        self.entries.get(key)
    }

    fn put(&mut self, key: String, value: V) {
        if self.entries.contains_key(&key) {
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
            }
        } else {
            while self.entries.len() >= self.capacity {
                if let Some(eldest) = self.order.pop_front() {
                    self.entries.remove(&eldest);
                } else {
                    break;
                }
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, value);
    }

    fn remove(&mut self, key: &str) -> Option<V> {
        let removed = self.entries.remove(key)?;
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            self.order.remove(pos);
        }
        Some(removed)
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    fn iter_ordered(&self) -> impl Iterator<Item = (&String, &V)> {
        self.order
            .iter()
            .filter_map(|k| self.entries.get(k).map(|v| (k, v)))
    }
}

// ---------------------------------------------------------------------------
// 3. NostrPeerInteropState (Wire Modes, Aliases, DM Relays, Outgoing Rumors)
// ---------------------------------------------------------------------------

/// Detected or preferred wire mode for a remote account-level Nostr pubkey.
/// Wire values match iOS `NostrPeerWireMode` & Android `NostrPeerWireMode` byte-for-byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NostrPeerWireMode {
    BitchatLegacyV2,
    BitchatNip44V2,
    StandardNip17Plaintext,
}

impl NostrPeerWireMode {
    pub fn wire_value(self) -> &'static str {
        match self {
            Self::BitchatLegacyV2 => "bitchatLegacyV2",
            Self::BitchatNip44V2 => "bitchatNIP44v2",
            Self::StandardNip17Plaintext => "standardNIP17Plaintext",
        }
    }

    pub fn from_wire_value(value: &str) -> Option<Self> {
        match value {
            "bitchatLegacyV2" => Some(Self::BitchatLegacyV2),
            "bitchatNIP44v2" => Some(Self::BitchatNip44V2),
            "standardNIP17Plaintext" => Some(Self::StandardNip17Plaintext),
            _ => None,
        }
    }
}

/// Bounded in-memory state + versioned v1 JSON persistence codec for account-level
/// Nostr peer wire modes, `nostr_<16hex>` aliases, kind-10050 DM relay lists, and
/// recently sent standard NIP-17 rumor IDs.
#[derive(Debug, Clone)]
pub struct NostrPeerInteropState {
    modes_by_pubkey: BoundedOrderedMap<NostrPeerWireMode>,
    dm_relays_by_pubkey: BoundedOrderedMap<Vec<String>>,
    account_aliases: BoundedOrderedMap<String>,
    /// Oldest-first `(rumor_id, sent_at_secs)`.
    own_outgoing_rumors: VecDeque<(String, i64)>,
    own_outgoing_rumor_set: HashSet<String>,
}

impl Default for NostrPeerInteropState {
    fn default() -> Self {
        Self::new()
    }
}

impl NostrPeerInteropState {
    pub fn new() -> Self {
        Self {
            modes_by_pubkey: BoundedOrderedMap::new(INTEROP_MAX_TRACKED_PEERS),
            dm_relays_by_pubkey: BoundedOrderedMap::new(INTEROP_MAX_TRACKED_PEERS),
            account_aliases: BoundedOrderedMap::new(INTEROP_MAX_TRACKED_PEERS),
            own_outgoing_rumors: VecDeque::new(),
            own_outgoing_rumor_set: HashSet::new(),
        }
    }

    /// Records wire mode for `pubkey_hex`. Returns `true` if state changed.
    pub fn record_mode(&mut self, mode: NostrPeerWireMode, pubkey_hex: &str) -> bool {
        let Some(normalized) = normalize_hex64(pubkey_hex) else {
            return false;
        };
        if self.modes_by_pubkey.get(&normalized) == Some(&mode) {
            return false;
        }
        self.modes_by_pubkey.put(normalized, mode);
        true
    }

    pub fn mode(&self, pubkey_hex: &str) -> Option<NostrPeerWireMode> {
        let normalized = normalize_hex64(pubkey_hex)?;
        self.modes_by_pubkey.get(&normalized).copied()
    }

    pub fn all_modes(&self) -> Vec<(String, NostrPeerWireMode)> {
        self.modes_by_pubkey
            .iter_ordered()
            .map(|(k, &v)| (k.clone(), v))
            .collect()
    }

    /// Records an outgoing standard NIP-17 rumor ID and prunes expired/overflow entries.
    /// Returns `true` if newly recorded.
    pub fn record_own_outgoing_rumor(&mut self, rumor_id: &str, now_secs: i64) -> bool {
        let Some(normalized) = normalize_hex64(rumor_id) else {
            return false;
        };
        if self.own_outgoing_rumor_set.contains(&normalized) {
            return false;
        }
        self.own_outgoing_rumor_set.insert(normalized.clone());
        self.own_outgoing_rumors.push_back((normalized, now_secs));
        self.prune_own_outgoing_rumors(now_secs);
        true
    }

    pub fn is_own_outgoing_rumor(&self, rumor_id: &str) -> bool {
        let Some(normalized) = normalize_hex64(rumor_id) else {
            return false;
        };
        self.own_outgoing_rumor_set.contains(&normalized)
    }

    fn prune_own_outgoing_rumors(&mut self, now_secs: i64) {
        let cutoff = now_secs.saturating_sub(INTEROP_OWN_OUTGOING_RUMOR_RETENTION_SECS);
        let mut retained = VecDeque::with_capacity(self.own_outgoing_rumors.len());
        while let Some((id, sent_at)) = self.own_outgoing_rumors.pop_front() {
            if sent_at < cutoff {
                self.own_outgoing_rumor_set.remove(&id);
            } else {
                retained.push_back((id, sent_at));
            }
        }
        self.own_outgoing_rumors = retained;
        while self.own_outgoing_rumors.len() > INTEROP_MAX_OWN_OUTGOING_RUMORS {
            if let Some((oldest_id, _)) = self.own_outgoing_rumors.pop_front() {
                self.own_outgoing_rumor_set.remove(&oldest_id);
            }
        }
    }

    /// Records `nostr_<16hex>` -> `pubkey_hex` alias. Returns `true` if state changed.
    pub fn record_account_dm_alias(&mut self, conv_key: &str, pubkey_hex: &str) -> bool {
        let Some(normalized) = normalize_hex64(pubkey_hex) else {
            return false;
        };
        let expected_key = format!("nostr_{}", &normalized[..16]);
        if conv_key != expected_key {
            return false;
        }
        if self.account_aliases.get(&expected_key).map(String::as_str) == Some(normalized.as_str())
        {
            return false;
        }
        self.account_aliases.put(expected_key, normalized);
        true
    }

    /// Resolves `nostr_<16hex>` to its 64-hex pubkey (checking explicit aliases, then modes).
    pub fn account_dm_pubkey(&self, conv_key: &str) -> Option<String> {
        let trimmed = conv_key.trim();
        let raw_prefix = trimmed.strip_prefix("nostr_")?;
        if raw_prefix.len() != 16 {
            return None;
        }
        let prefix = raw_prefix.to_ascii_lowercase();
        let normalized_key = format!("nostr_{prefix}");
        if let Some(pub_hex) = self.account_aliases.get(&normalized_key) {
            return Some(pub_hex.clone());
        }
        self.modes_by_pubkey
            .iter_ordered()
            .find(|(pub_hex, _)| pub_hex.starts_with(&prefix))
            .map(|(pub_hex, _)| pub_hex.clone())
    }

    /// Sanitizes, deduplicates, caps (8), and records DM relays for `pubkey_hex`.
    /// Empty sanitized list removes any existing entry. Returns `true` if state changed.
    pub fn record_dm_relays(&mut self, relays: &[String], pubkey_hex: &str) -> bool {
        let Some(normalized) = normalize_hex64(pubkey_hex) else {
            return false;
        };
        let mut sanitized = Vec::with_capacity(relays.len().min(INTEROP_MAX_RELAYS_PER_PEER));
        for raw in relays {
            if sanitized.len() >= INTEROP_MAX_RELAYS_PER_PEER {
                break;
            }
            if let Some(norm_url) = normalize_relay_url(raw, None) {
                if !sanitized.contains(&norm_url) {
                    sanitized.push(norm_url);
                }
            }
        }
        if sanitized.is_empty() {
            return self.dm_relays_by_pubkey.remove(&normalized).is_some();
        }
        if self.dm_relays_by_pubkey.get(&normalized) == Some(&sanitized) {
            return false;
        }
        self.dm_relays_by_pubkey.put(normalized, sanitized);
        true
    }

    pub fn dm_relays(&self, pubkey_hex: &str) -> Vec<String> {
        let Some(normalized) = normalize_hex64(pubkey_hex) else {
            return Vec::new();
        };
        self.dm_relays_by_pubkey
            .get(&normalized)
            .cloned()
            .unwrap_or_default()
    }

    pub fn clear(&mut self) {
        self.modes_by_pubkey.clear();
        self.dm_relays_by_pubkey.clear();
        self.account_aliases.clear();
        self.own_outgoing_rumors.clear();
        self.own_outgoing_rumor_set.clear();
    }

    /// Encodes current state to the version-1 JSON schema used for encrypted at-rest storage.
    pub fn encode_storage_json(&self) -> Vec<u8> {
        let mut root = Map::new();
        root.insert(
            "version".into(),
            Value::Number(INTEROP_STORAGE_VERSION.into()),
        );

        let mut modes = Map::new();
        for (pub_hex, &mode) in self.modes_by_pubkey.iter_ordered() {
            modes.insert(pub_hex.clone(), Value::String(mode.wire_value().into()));
        }
        root.insert("modes".into(), Value::Object(modes));

        let mut relays = Map::new();
        for (pub_hex, list) in self.dm_relays_by_pubkey.iter_ordered() {
            relays.insert(
                pub_hex.clone(),
                Value::Array(list.iter().cloned().map(Value::String).collect()),
            );
        }
        root.insert("dmRelays".into(), Value::Object(relays));

        let mut aliases = Map::new();
        for (alias, pub_hex) in self.account_aliases.iter_ordered() {
            aliases.insert(alias.clone(), Value::String(pub_hex.clone()));
        }
        root.insert("accountAliases".into(), Value::Object(aliases));

        let mut rumors = Map::new();
        for (id, sent_at) in &self.own_outgoing_rumors {
            rumors.insert(id.clone(), Value::Number((*sent_at).into()));
        }
        root.insert("ownOutgoingRumors".into(), Value::Object(rumors));

        // JSON objects do not keep their key order, so record it (oldest first) for eviction.
        let keys = |order: &VecDeque<String>| {
            Value::Array(order.iter().cloned().map(Value::String).collect())
        };
        let mut order = Map::new();
        order.insert("modes".into(), keys(&self.modes_by_pubkey.order));
        order.insert("dmRelays".into(), keys(&self.dm_relays_by_pubkey.order));
        order.insert("accountAliases".into(), keys(&self.account_aliases.order));
        root.insert("evictionOrder".into(), Value::Object(order));

        serde_json::to_vec(&Value::Object(root)).unwrap_or_default()
    }

    /// Parses and replaces state from version-1 JSON bytes, pruning expired rumors against `now_secs`.
    /// Returns `true` if parsed and loaded successfully.
    pub fn load_storage_json(&mut self, json_bytes: &[u8], now_secs: i64) -> bool {
        let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(json_bytes) else {
            return false;
        };
        if obj.get("version").and_then(Value::as_i64) != Some(INTEROP_STORAGE_VERSION) {
            return false;
        }

        self.clear();

        // Entries absent from the recorded order (e.g. older files) come first, as the oldest.
        let in_order = |section: &str| -> Vec<(&String, &Value)> {
            let Some(Value::Object(map)) = obj.get(section) else {
                return Vec::new();
            };
            let ranks: HashMap<&str, usize> = obj
                .get("evictionOrder")
                .and_then(|o| o.get(section))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .enumerate()
                .filter_map(|(i, k)| Some((k.as_str()?, i + 1)))
                .collect();
            let mut entries: Vec<_> = map.iter().collect();
            bitchat_wire::compact_sort_unstable_by(&mut entries, |(ka, _), (kb, _)| {
                ranks
                    .get(ka.as_str())
                    .copied()
                    .unwrap_or(0)
                    .cmp(&ranks.get(kb.as_str()).copied().unwrap_or(0))
                    .then_with(|| ka.cmp(kb))
            });
            entries
        };

        {
            for (k, v) in in_order("modes") {
                if let (Some(pub_hex), Some(mode)) = (
                    normalize_hex64(k),
                    v.as_str().and_then(NostrPeerWireMode::from_wire_value),
                ) {
                    self.modes_by_pubkey.put(pub_hex, mode);
                }
            }
        }

        {
            for (k, v) in in_order("dmRelays") {
                let Some(pub_hex) = normalize_hex64(k) else {
                    continue;
                };
                let Some(arr) = v.as_array() else {
                    continue;
                };
                let mut list = Vec::with_capacity(arr.len().min(INTEROP_MAX_RELAYS_PER_PEER));
                for item in arr {
                    if list.len() >= INTEROP_MAX_RELAYS_PER_PEER {
                        break;
                    }
                    if let Some(norm) = item.as_str().and_then(|s| normalize_relay_url(s, None)) {
                        if !list.contains(&norm) {
                            list.push(norm);
                        }
                    }
                }
                if !list.is_empty() {
                    self.dm_relays_by_pubkey.put(pub_hex, list);
                }
            }
        }

        {
            for (k, v) in in_order("accountAliases") {
                if let Some(pub_hex) = v.as_str().and_then(normalize_hex64) {
                    let expected = format!("nostr_{}", &pub_hex[..16]);
                    if k == &expected {
                        self.account_aliases.put(expected, pub_hex);
                    }
                }
            }
        }

        if let Some(Value::Object(rumors)) = obj.get("ownOutgoingRumors") {
            let mut pairs: Vec<(String, i64)> = rumors
                .iter()
                .filter_map(|(k, v)| Some((normalize_hex64(k)?, v.as_i64()?)))
                .collect();
            bitchat_wire::compact_sort_unstable_by(&mut pairs, |(ka, a), (kb, b)| {
                a.cmp(b).then_with(|| ka.cmp(kb))
            });
            for (id, sent_at) in pairs {
                if self.own_outgoing_rumor_set.insert(id.clone()) {
                    self.own_outgoing_rumors.push_back((id, sent_at));
                }
            }
        }
        self.prune_own_outgoing_rumors(now_secs);
        true
    }
}

// ---------------------------------------------------------------------------
// 4. Kind-10050 DM Relay List Publish Retry Schedule
// ---------------------------------------------------------------------------

/// Computes the next backoff step for a kind-10050 publication retry:
/// returns `(wait_now_ms, next_delay_ms)`.
pub fn dm_relay_list_retry_step(current_delay_ms: u64, max_delay_ms: u64) -> (u64, u64) {
    let wait = current_delay_ms;
    let next = current_delay_ms.saturating_mul(2).min(max_delay_ms);
    (wait, next)
}

/// Stateful exponential retry schedule for kind-10050 publication (`DmRelayListRetry`).
#[derive(Debug, Clone)]
pub struct DmRelayListRetrySchedule {
    initial_delay_ms: u64,
    max_delay_ms: u64,
    next_delay_ms: u64,
}

impl Default for DmRelayListRetrySchedule {
    fn default() -> Self {
        Self::new(
            DM_RELAY_RETRY_DEFAULT_INITIAL_MS,
            DM_RELAY_RETRY_DEFAULT_MAX_MS,
        )
    }
}

impl DmRelayListRetrySchedule {
    pub fn new(initial_delay_ms: u64, max_delay_ms: u64) -> Self {
        let max_d = max_delay_ms.max(initial_delay_ms);
        Self {
            initial_delay_ms,
            max_delay_ms: max_d,
            next_delay_ms: initial_delay_ms,
        }
    }

    /// Records the result of a publication attempt.
    /// - `accepted == true`: resets backoff and returns `None`.
    /// - `accepted == false`: returns `Some(wait_ms)` and doubles the next delay (capped at `max_delay_ms`).
    pub fn on_result(&mut self, accepted: bool) -> Option<u64> {
        if accepted {
            self.next_delay_ms = self.initial_delay_ms;
            return None;
        }
        let (wait, next) = dm_relay_list_retry_step(self.next_delay_ms, self.max_delay_ms);
        self.next_delay_ms = next;
        Some(wait)
    }

    pub fn reset(&mut self) {
        self.next_delay_ms = self.initial_delay_ms;
    }

    pub fn current_next_delay_ms(&self) -> u64 {
        self.next_delay_ms
    }
}

// ---------------------------------------------------------------------------
// 5. Sans-I/O Kind-10050 DM Relay List Resolver State Machine
// ---------------------------------------------------------------------------

/// Filters `resolved_relays` to those absent from `already_sent_to`.
pub fn missed_inbox_relays(resolved_relays: &[String], already_sent_to: &[String]) -> Vec<String> {
    resolved_relays
        .iter()
        .filter(|r| !already_sent_to.contains(r))
        .cloned()
        .collect()
}

/// Newly started kind-10050 lookup slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmRelayStartedLookup {
    pub pubkey: String,
    pub subscription_id: String,
    pub generation: u64,
}

/// Decision returned by [`DmRelayListResolverState::request_lookup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DmRelayLookupRequestOutcome {
    Skip,
    JoinInFlight {
        pubkey: String,
        subscription_id: String,
    },
    JoinPending {
        pubkey: String,
    },
    EnqueuedPending {
        pubkey: String,
        evicted_oldest_pubkey: Option<String>,
    },
    StartNow {
        lookup: DmRelayStartedLookup,
    },
}

/// Decision returned by [`DmRelayListResolverState::on_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DmRelayEventOutcome {
    Ignored,
    Resolved {
        pubkey: String,
        subscription_id: String,
        relays: Vec<String>,
        started_next: Vec<DmRelayStartedLookup>,
    },
}

/// Decision returned by [`DmRelayListResolverState::finish_lookup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmRelayFinishOutcome {
    pub removed: bool,
    pub started_next: Vec<DmRelayStartedLookup>,
}

#[derive(Debug, Clone)]
struct ActiveSlot {
    subscription_id: String,
    generation: u64,
    /// A relay repeated the list we already have. The lookup stays open for a newer one, but
    /// ending without one is not a failure.
    confirmed_current: bool,
}

/// Sans-I/O concurrency-capped (8), cooldown-gated, newer-version-aware scheduler for
/// NIP-17 kind-10050 DM relay list lookups.
#[derive(Debug, Clone, Copy)]
struct LookupCooldown {
    since_ms: u64,
    duration_ms: u64,
    unresolved_in_a_row: u32,
}

#[derive(Debug, Clone)]
pub struct DmRelayListResolverState {
    query_cooldown_ms: u64,
    generation: u64,
    next_sub_seq: u64,
    cooldowns: BoundedOrderedMap<LookupCooldown>,
    best_event_by_pubkey: BoundedOrderedMap<(i64, String)>,
    in_flight: HashMap<String, ActiveSlot>,
    pending_queue: VecDeque<String>,
}

impl Default for DmRelayListResolverState {
    fn default() -> Self {
        Self::new(DM_RESOLVER_DEFAULT_QUERY_COOLDOWN_MS)
    }
}

impl DmRelayListResolverState {
    pub fn new(query_cooldown_ms: u64) -> Self {
        Self {
            query_cooldown_ms,
            generation: 0,
            next_sub_seq: 0,
            cooldowns: BoundedOrderedMap::new(DM_RESOLVER_MAX_TRACKED_PUBKEYS),
            best_event_by_pubkey: BoundedOrderedMap::new(DM_RESOLVER_MAX_TRACKED_PUBKEYS),
            in_flight: HashMap::new(),
            pending_queue: VecDeque::new(),
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn is_cooling_down(&self, normalized_pubkey: &str, now_ms: u64) -> bool {
        // A clock that moved back (`checked_sub` is `None`) ends the cooldown.
        self.cooldowns.get(normalized_pubkey).is_some_and(|c| {
            now_ms
                .checked_sub(c.since_ms)
                .is_some_and(|elapsed| elapsed < c.duration_ms)
        })
    }

    fn begin_lookup(&mut self, normalized_pubkey: String, now_ms: u64) -> DmRelayStartedLookup {
        let unresolved_in_a_row = self
            .cooldowns
            .get(&normalized_pubkey)
            .map_or(0, |c| c.unresolved_in_a_row);
        self.cooldowns.put(
            normalized_pubkey.clone(),
            LookupCooldown {
                since_ms: now_ms,
                duration_ms: self.query_cooldown_ms,
                unresolved_in_a_row,
            },
        );
        self.next_sub_seq = self.next_sub_seq.saturating_add(1);
        let sub_id = format!(
            "dm-relays-{}-{:08x}",
            &normalized_pubkey[..12],
            self.next_sub_seq
        );
        let gen = self.generation;
        self.in_flight.insert(
            normalized_pubkey.clone(),
            ActiveSlot {
                subscription_id: sub_id.clone(),
                generation: gen,
                confirmed_current: false,
            },
        );
        DmRelayStartedLookup {
            pubkey: normalized_pubkey,
            subscription_id: sub_id,
            generation: gen,
        }
    }

    fn start_queued_lookups(&mut self, now_ms: u64) -> Vec<DmRelayStartedLookup> {
        let mut started = Vec::new();
        while self.in_flight.len() < DM_RESOLVER_MAX_CONCURRENT_LOOKUPS {
            let Some(next) = self.pending_queue.pop_front() else {
                break;
            };
            if self.in_flight.contains_key(&next) || self.is_cooling_down(&next, now_ms) {
                continue;
            }
            started.push(self.begin_lookup(next, now_ms));
        }
        started
    }

    /// Requests a lookup for `pubkey_hex` at `now_ms`.
    pub fn request_lookup(&mut self, pubkey_hex: &str, now_ms: u64) -> DmRelayLookupRequestOutcome {
        let Some(normalized) = normalize_hex64(pubkey_hex) else {
            return DmRelayLookupRequestOutcome::Skip;
        };
        if let Some(active) = self.in_flight.get(&normalized) {
            return DmRelayLookupRequestOutcome::JoinInFlight {
                pubkey: normalized,
                subscription_id: active.subscription_id.clone(),
            };
        }
        if self.pending_queue.iter().any(|k| k == &normalized) {
            return DmRelayLookupRequestOutcome::JoinPending { pubkey: normalized };
        }
        if self.is_cooling_down(&normalized, now_ms) {
            return DmRelayLookupRequestOutcome::Skip;
        }
        if self.in_flight.len() >= DM_RESOLVER_MAX_CONCURRENT_LOOKUPS {
            let mut evicted = None;
            while self.pending_queue.len() >= DM_RESOLVER_MAX_PENDING_LOOKUPS {
                evicted = self.pending_queue.pop_front();
            }
            self.pending_queue.push_back(normalized.clone());
            return DmRelayLookupRequestOutcome::EnqueuedPending {
                pubkey: normalized,
                evicted_oldest_pubkey: evicted,
            };
        }
        let lookup = self.begin_lookup(normalized, now_ms);
        DmRelayLookupRequestOutcome::StartNow { lookup }
    }

    /// Processes an incoming Nostr event for an active lookup. Verifies author match,
    /// generation match, kind-10050 signature + public `wss://` relay list, and that the list is
    /// newer than the best one seen. A repeat of that one leaves the lookup open, because a slower
    /// relay may have a newer list; `finish_lookup` then applies the full query cooldown.
    pub fn on_event(
        &mut self,
        pubkey_hex: &str,
        subscription_id: &str,
        lookup_generation: u64,
        event: &NostrEvent,
        now_ms: u64,
    ) -> DmRelayEventOutcome {
        if self.generation != lookup_generation {
            return DmRelayEventOutcome::Ignored;
        }
        let Some(normalized) = normalize_hex64(pubkey_hex) else {
            return DmRelayEventOutcome::Ignored;
        };
        let is_current_slot = self.in_flight.get(&normalized).is_some_and(|slot| {
            slot.subscription_id == subscription_id && slot.generation == lookup_generation
        });
        if !is_current_slot {
            return DmRelayEventOutcome::Ignored;
        }
        if !event.pubkey.eq_ignore_ascii_case(&normalized) {
            return DmRelayEventOutcome::Ignored;
        }
        let parsed = parse_dm_relay_list(event);
        if parsed.is_empty() {
            return DmRelayEventOutcome::Ignored;
        }
        // NIP-01: the newest replaceable event wins, and the lowest ID among equally new ones.
        if let Some((best_at, best_id)) = self.best_event_by_pubkey.get(&normalized) {
            if event.created_at < *best_at || (event.created_at == *best_at && event.id >= *best_id)
            {
                if event.id == *best_id {
                    if let Some(slot) = self.in_flight.get_mut(&normalized) {
                        slot.confirmed_current = true;
                    }
                }
                return DmRelayEventOutcome::Ignored;
            }
        }
        self.best_event_by_pubkey
            .put(normalized.clone(), (event.created_at, event.id.clone()));
        self.in_flight.remove(&normalized);
        if let Some(cooldown) = self.cooldowns.entries.get_mut(&normalized) {
            cooldown.unresolved_in_a_row = 0;
        }
        let started_next = self.start_queued_lookups(now_ms);
        DmRelayEventOutcome::Resolved {
            pubkey: normalized,
            subscription_id: subscription_id.to_owned(),
            relays: parsed,
            started_next,
        }
    }

    /// Completes (e.g. times out or fails) an active lookup if still current,
    /// starting any queued pending lookups that fit in freed slots. The pubkey can be looked up
    /// again after `DM_RESOLVER_UNRESOLVED_RETRY_MS`, doubling up to the full query cooldown, which
    /// applies at once if a relay confirmed the list we already have.
    pub fn finish_lookup(
        &mut self,
        pubkey_hex: &str,
        subscription_id: &str,
        now_ms: u64,
    ) -> DmRelayFinishOutcome {
        let Some(normalized) = normalize_hex64(pubkey_hex) else {
            return DmRelayFinishOutcome {
                removed: false,
                started_next: Vec::new(),
            };
        };
        let matches = self
            .in_flight
            .get(&normalized)
            .is_some_and(|slot| slot.subscription_id == subscription_id);
        if !matches {
            return DmRelayFinishOutcome {
                removed: false,
                started_next: Vec::new(),
            };
        }
        let confirmed_current = self
            .in_flight
            .remove(&normalized)
            .is_some_and(|slot| slot.confirmed_current);
        if confirmed_current {
            self.cooldowns.put(
                normalized,
                LookupCooldown {
                    since_ms: now_ms,
                    duration_ms: self.query_cooldown_ms,
                    unresolved_in_a_row: 0,
                },
            );
            return DmRelayFinishOutcome {
                removed: true,
                started_next: self.start_queued_lookups(now_ms),
            };
        }
        let failures = self
            .cooldowns
            .get(&normalized)
            .map_or(0, |c| c.unresolved_in_a_row);
        let retry_ms = DM_RESOLVER_UNRESOLVED_RETRY_MS
            .saturating_mul(1u64.checked_shl(failures.min(32)).unwrap_or(u64::MAX))
            .min(self.query_cooldown_ms);
        self.cooldowns.put(
            normalized,
            LookupCooldown {
                since_ms: now_ms,
                duration_ms: retry_ms,
                unresolved_in_a_row: failures.saturating_add(1),
            },
        );
        let started_next = self.start_queued_lookups(now_ms);
        DmRelayFinishOutcome {
            removed: true,
            started_next,
        }
    }

    /// Bumps generation, clears all caches/queues, and returns previously active subscription IDs.
    pub fn clear(&mut self) -> Vec<String> {
        self.generation = self.generation.saturating_add(1);
        self.cooldowns.clear();
        self.best_event_by_pubkey.clear();
        self.pending_queue.clear();
        let active_subs: Vec<String> = self
            .in_flight
            .values()
            .map(|slot| slot.subscription_id.clone())
            .collect();
        self.in_flight.clear();
        active_subs
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_keypair;
    use crate::protocol::create_dm_relay_list_event;

    #[test]
    fn dedup_lru_evicts_least_recently_used_and_counts_accurately() {
        let mut dedup = NostrEventDeduplicator::new(2);
        assert!(!dedup.is_duplicate("a"));
        assert!(!dedup.is_duplicate("b"));
        // Touch "a" so "b" becomes LRU.
        assert!(dedup.is_duplicate("a"));
        assert!(!dedup.is_duplicate("c")); // evicts "b"
        assert!(dedup.contains("a"));
        assert!(dedup.contains("c"));
        assert!(!dedup.contains("b"));
        let stats = dedup.stats();
        assert_eq!(stats.capacity, 2);
        assert_eq!(stats.current_size, 2);
        assert_eq!(stats.total_checks, 4);
        assert_eq!(stats.duplicate_count, 1);
        assert_eq!(stats.eviction_count, 1);
        assert!((stats.hit_rate - 0.25).abs() < 1e-9);
        dedup.clear();
        assert_eq!(dedup.len(), 0);
        assert_eq!(dedup.stats().total_checks, 0);
    }

    #[test]
    fn interop_state_roundtrip_retention_and_alias_resolution() {
        let peer_a = "a".repeat(64);
        let peer_b = "b".repeat(64);
        let rumor_1 = "c".repeat(64);
        let rumor_2 = "d".repeat(64);

        let mut state = NostrPeerInteropState::new();
        assert!(state.record_mode(NostrPeerWireMode::BitchatNip44V2, &peer_a.to_uppercase()));
        assert!(!state.record_mode(NostrPeerWireMode::BitchatNip44V2, &peer_a));
        assert_eq!(state.mode(&peer_a), Some(NostrPeerWireMode::BitchatNip44V2));
        // Mode fallback resolves nostr_<16hex> even without explicit alias.
        assert_eq!(
            state.account_dm_pubkey(&format!("nostr_{}", &peer_a[..16])),
            Some(peer_a.clone())
        );

        assert!(state.record_account_dm_alias(&format!("nostr_{}", &peer_b[..16]), &peer_b));
        assert!(!state.record_account_dm_alias("nostr_0000000000000000", &peer_b));
        assert_eq!(
            state.account_dm_pubkey(&format!("nostr_{}", &peer_b[..16])),
            Some(peer_b.clone())
        );

        assert!(state.record_dm_relays(
            &[
                "WSS://Relay-One.Example.ORG:443/".into(),
                "wss://127.0.0.1".into(),
                "wss://relay-one.example.org".into(),
            ],
            &peer_a
        ));
        assert_eq!(
            state.dm_relays(&peer_a),
            vec!["wss://relay-one.example.org".to_string()]
        );

        let t0 = 1_700_000_000;
        assert!(state.record_own_outgoing_rumor(&rumor_1.to_uppercase(), t0));
        assert!(state.is_own_outgoing_rumor(&rumor_1));

        let encoded = state.encode_storage_json();
        let mut reloaded = NostrPeerInteropState::new();
        assert!(reloaded.load_storage_json(&encoded, t0 + 100));
        assert_eq!(
            reloaded.mode(&peer_a),
            Some(NostrPeerWireMode::BitchatNip44V2)
        );
        assert_eq!(
            reloaded.dm_relays(&peer_a),
            vec!["wss://relay-one.example.org".to_string()]
        );
        assert!(reloaded.is_own_outgoing_rumor(&rumor_1));

        // Past 72h retention, rumor_1 is pruned on next record or load.
        let expired_now = t0 + INTEROP_OWN_OUTGOING_RUMOR_RETENTION_SECS + 1;
        assert!(reloaded.record_own_outgoing_rumor(&rumor_2, expired_now));
        assert!(!reloaded.is_own_outgoing_rumor(&rumor_1));
        assert!(reloaded.is_own_outgoing_rumor(&rumor_2));
    }

    #[test]
    fn interop_storage_keeps_eviction_order() {
        let key = |i: usize| format!("{:064x}", (i * 7_919) % 100_003 + 1);
        let mut state = NostrPeerInteropState::new();
        let cap = state.modes_by_pubkey.capacity;
        for i in 0..cap {
            state.record_mode(NostrPeerWireMode::BitchatNip44V2, &key(i));
        }
        let mut reloaded = NostrPeerInteropState::new();
        assert!(reloaded.load_storage_json(&state.encode_storage_json(), 0));
        assert_eq!(reloaded.modes_by_pubkey.order, state.modes_by_pubkey.order);
        reloaded.record_mode(NostrPeerWireMode::BitchatNip44V2, &key(cap));
        assert_eq!(reloaded.mode(&key(0)), None);
        assert!((1..=cap).all(|i| reloaded.mode(&key(i)).is_some()));

        // Files written without the order still load.
        let mut old: Value = serde_json::from_slice(&state.encode_storage_json()).unwrap();
        old.as_object_mut().unwrap().remove("evictionOrder");
        assert!(reloaded.load_storage_json(&serde_json::to_vec(&old).unwrap(), 0));
        assert_eq!(reloaded.modes_by_pubkey.entries.len(), cap);
    }

    #[test]
    fn retry_schedule_doubles_caps_and_resets() {
        let mut retry = DmRelayListRetrySchedule::new(30_000, 60_000);
        assert_eq!(retry.on_result(false), Some(30_000));
        assert_eq!(retry.on_result(false), Some(60_000));
        assert_eq!(retry.on_result(false), Some(60_000));
        assert_eq!(retry.on_result(true), None);
        assert_eq!(retry.on_result(false), Some(30_000));
        retry.reset();
        assert_eq!(retry.current_next_delay_ms(), 30_000);
    }

    #[test]
    fn resolver_enforces_concurrency_newer_version_and_cooldown() {
        let mut resolver = DmRelayListResolverState::new(60_000);
        let kp = generate_keypair().unwrap();

        let started = match resolver.request_lookup(&kp.public_key_hex, 1_000_000) {
            DmRelayLookupRequestOutcome::StartNow { lookup } => lookup,
            other => panic!("expected StartNow, got {other:?}"),
        };
        assert!(matches!(
            resolver.request_lookup(&kp.public_key_hex, 1_000_000),
            DmRelayLookupRequestOutcome::JoinInFlight { .. }
        ));

        let ev_old =
            create_dm_relay_list_event(&["wss://old.example.org".into()], &kp.private_key_hex, 400)
                .unwrap();
        let resolved = resolver.on_event(
            &kp.public_key_hex,
            &started.subscription_id,
            started.generation,
            &ev_old,
            1_000_100,
        );
        assert!(matches!(
            resolved,
            DmRelayEventOutcome::Resolved { ref relays, .. } if relays == &vec!["wss://old.example.org".to_string()]
        ));

        // Cooldown blocks immediate re-query.
        assert_eq!(
            resolver.request_lookup(&kp.public_key_hex, 1_059_999),
            DmRelayLookupRequestOutcome::Skip
        );

        // After cooldown, repeat of cached timestamp 400 is ignored; newer 500 resolves.
        let started2 = match resolver.request_lookup(&kp.public_key_hex, 1_060_001) {
            DmRelayLookupRequestOutcome::StartNow { lookup } => lookup,
            other => panic!("expected StartNow after cooldown, got {other:?}"),
        };
        assert_eq!(
            resolver.on_event(
                &kp.public_key_hex,
                &started2.subscription_id,
                started2.generation,
                &ev_old,
                1_060_100,
            ),
            DmRelayEventOutcome::Ignored
        );
        let ev_new =
            create_dm_relay_list_event(&["wss://new.example.org".into()], &kp.private_key_hex, 500)
                .unwrap();
        assert!(matches!(
            resolver.on_event(
                &kp.public_key_hex,
                &started2.subscription_id,
                started2.generation,
                &ev_new,
                1_060_200,
            ),
            DmRelayEventOutcome::Resolved { ref relays, .. } if relays == &vec!["wss://new.example.org".to_string()]
        ));

        // Concurrency cap of 8 queues excess lookups and promotes them as slots free up.
        let peers: Vec<String> = (1..=10).map(|i| format!("{i:064x}")).collect();
        let mut active = Vec::new();
        for p in &peers[..8] {
            match resolver.request_lookup(p, 2_000_000) {
                DmRelayLookupRequestOutcome::StartNow { lookup } => active.push(lookup),
                other => panic!("expected StartNow, got {other:?}"),
            }
        }
        assert!(matches!(
            resolver.request_lookup(&peers[8], 2_000_000),
            DmRelayLookupRequestOutcome::EnqueuedPending { .. }
        ));
        assert!(matches!(
            resolver.request_lookup(&peers[9], 2_000_000),
            DmRelayLookupRequestOutcome::EnqueuedPending { .. }
        ));
        let finished =
            resolver.finish_lookup(&active[0].pubkey, &active[0].subscription_id, 2_000_100);
        assert!(finished.removed);
        assert_eq!(finished.started_next.len(), 1);
        assert_eq!(finished.started_next[0].pubkey, peers[8]);

        assert_eq!(
            missed_inbox_relays(
                &["wss://a.example.org".into(), "wss://b.example.org".into()],
                &["wss://a.example.org".into()]
            ),
            vec!["wss://b.example.org".to_string()]
        );
    }

    #[test]
    fn an_unanswered_relay_lookup_is_retried_soon_and_then_less_often() {
        let key = "ab".repeat(32);
        let mut resolver = DmRelayListResolverState::new(100_000);
        let mut now = 1_000_000u64;
        for wait in [20_000, 40_000, 80_000, 100_000, 100_000] {
            let DmRelayLookupRequestOutcome::StartNow { lookup } =
                resolver.request_lookup(&key, now)
            else {
                panic!("lookup did not start at {now}");
            };
            now += 4_000;
            assert!(
                resolver
                    .finish_lookup(&key, &lookup.subscription_id, now)
                    .removed
            );
            assert_eq!(
                resolver.request_lookup(&key, now + wait - 1),
                DmRelayLookupRequestOutcome::Skip
            );
            now += wait;
        }
        // The clock moving back ends the cooldown instead of extending it.
        assert!(matches!(
            resolver.request_lookup(&key, 5),
            DmRelayLookupRequestOutcome::StartNow { .. }
        ));
    }
}
