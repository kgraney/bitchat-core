//! Sans-I/O disappearing message timers, replay-resurrection tombstones, bounded snapshot
//! pruning, orphan media collection, disk+live reconciliation, and legacy location-thread key
//! migration matching iOS `EncryptedHistoryStore.swift` and `ScopedReadReceipt.swift`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use bitchat_wire::RemoteMediaDescriptor;
use serde::Serialize;

pub const HISTORY_SNAPSHOT_VERSION: u32 = 1;
pub const HISTORY_MAX_MESSAGES_PER_CONVERSATION: usize = 500;
pub const HISTORY_MAX_DELETED_MESSAGE_IDS: usize = 512;
pub const HISTORY_MAX_PENDING_PUSH_HANDOFF_ACKS: usize = 256;
pub const HISTORY_DELETED_TOMBSTONE_TTL_SECS: i64 = 7 * 24 * 60 * 60;
pub const HISTORY_SEALING_AAD: &[u8] = b"bitchat.private-history.v1";

/// Per-conversation disappearing message retention policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DisappearingTimer {
    Off,
    Hours24,
    Days7,
    Ephemeral,
}

impl DisappearingTimer {
    /// Retention duration in seconds: `None` = keep until wiped, `Some(0)` = RAM-only.
    pub const fn duration_secs(self) -> Option<i64> {
        match self {
            Self::Off => None,
            Self::Hours24 => Some(24 * 60 * 60),
            Self::Days7 => Some(7 * 24 * 60 * 60),
            Self::Ephemeral => Some(0),
        }
    }

    /// Monotonic privacy strictness rank used when reconciling aliases:
    /// `Ephemeral (3) > Hours24 (2) > Days7 (1) > Off (0)`.
    pub const fn strictness_rank(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Days7 => 1,
            Self::Hours24 => 2,
            Self::Ephemeral => 3,
        }
    }

    pub const fn stricter(lhs: Self, rhs: Self) -> Self {
        if lhs.strictness_rank() >= rhs.strictness_rank() {
            lhs
        } else {
            rhs
        }
    }

    pub const fn is_positive_duration(self) -> bool {
        matches!(self, Self::Hours24 | Self::Days7)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Hours24 => "hours24",
            Self::Days7 => "days7",
            Self::Ephemeral => "ephemeral",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "off" => Some(Self::Off),
            "hours24" => Some(Self::Hours24),
            "days7" => Some(Self::Days7),
            "ephemeral" => Some(Self::Ephemeral),
            _ => None,
        }
    }
}

/// Returns the thread-scoped key (`Some(peer_id)`) for `nostr_` threads and `None` for mesh /
/// Noise-key threads so two identities receiving the same message ID never share READ or
/// deletion tombstones.
pub fn scoped_nostr_thread_id(peer_id: &str) -> Option<&str> {
    peer_id.starts_with("nostr_").then_some(peer_id)
}

/// A deleted message tombstone scoped to a single `nostr_` thread.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct ThreadTombstone {
    pub thread_id: String,
    pub message_id: String,
}

/// A handled read receipt (sent or withheld) scoped to a single `nostr_` thread.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct ScopedReadReceipt {
    pub thread_id: String,
    pub message_id: String,
}

/// Lightweight message projection used by snapshot pruning and merge reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HistoryMessageRecord {
    pub id: String,
    pub sender_peer_id: String,
    pub content: String,
    pub timestamp_secs: i64,
    /// Monotonic delivery rank (higher wins when merging duplicate message IDs).
    pub delivery_rank: u8,
}

/// Portable encrypted-history snapshot matching iOS `EncryptedHistoryStore.Snapshot`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct HistorySnapshot {
    pub version: u32,
    pub messages_by_peer_id: BTreeMap<String, Vec<HistoryMessageRecord>>,
    pub timers_by_peer_id: BTreeMap<String, DisappearingTimer>,
    pub unread_peer_ids: Vec<String>,
    pub first_unread_message_id_by_peer_id: BTreeMap<String, String>,
    pub nostr_key_mapping: BTreeMap<String, String>,
    pub geo_dm_geohash_by_peer_id: BTreeMap<String, String>,
    pub nostr_wire_modes_by_pubkey: BTreeMap<String, String>,
    pub sent_read_receipts: Vec<String>,
    pub withheld_read_receipts: Vec<String>,
    pub scoped_read_receipts: Vec<ScopedReadReceipt>,
    pub scoped_withheld_read_receipts: Vec<ScopedReadReceipt>,
    pub pending_push_handoff_ack_ids: Vec<String>,
    pub deleted_message_ids: Vec<String>,
    pub deleted_thread_messages: Vec<ThreadTombstone>,
    pub deleted_before_by_key: BTreeMap<String, i64>,
}

impl HistorySnapshot {
    pub fn is_empty(&self) -> bool {
        self.messages_by_peer_id.values().all(Vec::is_empty)
            && self.timers_by_peer_id.is_empty()
            && self.deleted_message_ids.is_empty()
            && self.deleted_thread_messages.is_empty()
            && self.deleted_before_by_key.is_empty()
    }

    pub fn from_json_str(raw: &str) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_str(raw).ok()?;
        let obj = v.as_object()?;
        let str_vec = |key: &str| -> Vec<String> {
            obj.get(key)
                .and_then(|x| x.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|i| i.as_str().map(ToOwned::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        let str_map = |key: &str| -> BTreeMap<String, String> {
            let mut out = BTreeMap::new();
            if let Some(m) = obj.get(key).and_then(|x| x.as_object()) {
                for (k, val) in m {
                    if let Some(s) = val.as_str() {
                        out.insert(k.clone(), s.to_owned());
                    }
                }
            }
            out
        };
        let mut messages_by_peer_id = BTreeMap::new();
        if let Some(m) = obj.get("messages_by_peer_id").and_then(|x| x.as_object()) {
            for (peer, arr_v) in m {
                if let Some(arr) = arr_v.as_array() {
                    let mut msgs = Vec::with_capacity(arr.len());
                    for mv in arr {
                        let Some(mo) = mv.as_object() else { continue };
                        let (Some(id), Some(sender), Some(content), Some(ts)) = (
                            mo.get("id").and_then(|x| x.as_str()),
                            mo.get("sender_peer_id").and_then(|x| x.as_str()),
                            mo.get("content").and_then(|x| x.as_str()),
                            mo.get("timestamp_secs").and_then(|x| x.as_i64()),
                        ) else {
                            continue;
                        };
                        let rank = mo
                            .get("delivery_rank")
                            .and_then(|x| x.as_u64())
                            .unwrap_or(0) as u8;
                        msgs.push(HistoryMessageRecord {
                            id: id.to_owned(),
                            sender_peer_id: sender.to_owned(),
                            content: content.to_owned(),
                            timestamp_secs: ts,
                            delivery_rank: rank,
                        });
                    }
                    messages_by_peer_id.insert(peer.clone(), msgs);
                }
            }
        }
        let mut timers_by_peer_id = BTreeMap::new();
        if let Some(m) = obj.get("timers_by_peer_id").and_then(|x| x.as_object()) {
            for (k, tv) in m {
                if let Some(t) = tv.as_str().and_then(DisappearingTimer::parse) {
                    timers_by_peer_id.insert(k.clone(), t);
                }
            }
        }
        let parse_pairs = |key: &str| -> Vec<(String, String)> {
            obj.get(key)
                .and_then(|x| x.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| {
                            let o = x.as_object()?;
                            Some((
                                o.get("thread_id")?.as_str()?.to_owned(),
                                o.get("message_id")?.as_str()?.to_owned(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut deleted_before_by_key = BTreeMap::new();
        if let Some(m) = obj.get("deleted_before_by_key").and_then(|x| x.as_object()) {
            for (k, val) in m {
                if let Some(ts) = val.as_i64() {
                    deleted_before_by_key.insert(k.clone(), ts);
                }
            }
        }
        Some(Self {
            version: obj
                .get("version")
                .and_then(|x| x.as_u64())
                .unwrap_or(u64::from(HISTORY_SNAPSHOT_VERSION)) as u32,
            messages_by_peer_id,
            timers_by_peer_id,
            unread_peer_ids: str_vec("unread_peer_ids"),
            first_unread_message_id_by_peer_id: str_map("first_unread_message_id_by_peer_id"),
            nostr_key_mapping: str_map("nostr_key_mapping"),
            geo_dm_geohash_by_peer_id: str_map("geo_dm_geohash_by_peer_id"),
            nostr_wire_modes_by_pubkey: str_map("nostr_wire_modes_by_pubkey"),
            sent_read_receipts: str_vec("sent_read_receipts"),
            withheld_read_receipts: str_vec("withheld_read_receipts"),
            scoped_read_receipts: parse_pairs("scoped_read_receipts")
                .into_iter()
                .map(|(thread_id, message_id)| ScopedReadReceipt {
                    thread_id,
                    message_id,
                })
                .collect(),
            scoped_withheld_read_receipts: parse_pairs("scoped_withheld_read_receipts")
                .into_iter()
                .map(|(thread_id, message_id)| ScopedReadReceipt {
                    thread_id,
                    message_id,
                })
                .collect(),
            pending_push_handoff_ack_ids: str_vec("pending_push_handoff_ack_ids"),
            deleted_message_ids: str_vec("deleted_message_ids"),
            deleted_thread_messages: parse_pairs("deleted_thread_messages")
                .into_iter()
                .map(|(thread_id, message_id)| ThreadTombstone {
                    thread_id,
                    message_id,
                })
                .collect(),
            deleted_before_by_key,
        })
    }
}

/// Result of pruning a history snapshot: pruned snapshot + orphaned encrypted remote media
/// descriptors whose local decrypted caches can safely be removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrunedHistorySnapshot {
    pub snapshot: HistorySnapshot,
    pub orphaned_remote_media: Vec<RemoteMediaDescriptor>,
}

/// Pure disappearing-message timer filter matching `EncryptedHistoryStore.filterMessages`.
pub fn filter_messages_by_timer(
    messages: &[HistoryMessageRecord],
    timer: DisappearingTimer,
    now_secs: i64,
) -> Vec<HistoryMessageRecord> {
    match timer {
        DisappearingTimer::Off => messages.to_vec(),
        DisappearingTimer::Ephemeral => Vec::new(),
        DisappearingTimer::Hours24 | DisappearingTimer::Days7 => {
            let duration = timer.duration_secs().unwrap_or(0);
            let cutoff = now_secs.saturating_sub(duration);
            messages
                .iter()
                .filter(|m| m.timestamp_secs >= cutoff)
                .cloned()
                .collect()
        }
    }
}

/// Sans-I/O disappearing timer & deletion tombstone policy engine.
#[derive(Debug, Default, Clone)]
pub struct HistoryPolicyState {
    timers: HashMap<String, DisappearingTimer>,
    active_positive_timer_count: usize,
    is_load_in_flight: bool,
    load_unavailable: bool,
    deleted_message_ids: VecDeque<String>,
    deleted_message_id_set: HashSet<String>,
    deleted_thread_messages: VecDeque<ThreadTombstone>,
    deleted_thread_message_set: HashSet<ThreadTombstone>,
    deleted_before_by_key: HashMap<String, i64>,
}

impl HistoryPolicyState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_load_state(&mut self, is_load_in_flight: bool, load_unavailable: bool) {
        self.is_load_in_flight = is_load_in_flight;
        self.load_unavailable = load_unavailable;
    }

    pub fn has_pending_timer_load(&self) -> bool {
        self.is_load_in_flight || self.load_unavailable
    }

    pub fn active_positive_timer_count(&self) -> usize {
        self.active_positive_timer_count
    }

    pub fn timer_for(&self, peer_id: &str) -> DisappearingTimer {
        self.timers
            .get(peer_id)
            .copied()
            .unwrap_or(DisappearingTimer::Off)
    }

    /// Fail-closed check: returns `true` when media for `peer_id` MUST stay RAM-only
    /// (conversation is `.ephemeral` OR durable timers have not finished loading).
    pub fn requires_memory_only_media(&self, peer_id: &str) -> bool {
        self.is_load_in_flight
            || self.load_unavailable
            || self.timer_for(peer_id) == DisappearingTimer::Ephemeral
    }

    /// Sets `timer` for `peer_id`. Returns `true` if the conversation just transitioned into
    /// `DisappearingTimer::Ephemeral`.
    pub fn set_timer(&mut self, peer_id: &str, timer: DisappearingTimer) -> bool {
        let prev = self.timer_for(peer_id);
        let became_ephemeral =
            timer == DisappearingTimer::Ephemeral && prev != DisappearingTimer::Ephemeral;
        let was_pos = prev.is_positive_duration();
        let is_pos = timer.is_positive_duration();
        if was_pos != is_pos {
            if is_pos {
                self.active_positive_timer_count += 1;
            } else {
                self.active_positive_timer_count =
                    self.active_positive_timer_count.saturating_sub(1);
            }
        }
        if timer == DisappearingTimer::Off {
            self.timers.remove(peer_id);
        } else {
            self.timers.insert(peer_id.to_string(), timer);
        }
        became_ephemeral
    }

    /// Moves a disappearing timer across peer ID aliases, keeping the stricter timer.
    pub fn migrate_timer(&mut self, old_peer_id: &str, new_peer_id: &str) -> bool {
        if old_peer_id == new_peer_id {
            return false;
        }
        let old_timer = self.timer_for(old_peer_id);
        let new_timer = self.timer_for(new_peer_id);
        if old_timer.is_positive_duration() {
            self.active_positive_timer_count = self.active_positive_timer_count.saturating_sub(1);
        }
        self.timers.remove(old_peer_id);
        let merged = DisappearingTimer::stricter(old_timer, new_timer);
        self.set_timer(new_peer_id, merged)
    }

    /// Reconciles destination timer with source timer without removing the source.
    pub fn reconcile_timer(&mut self, source_peer_id: &str, destination_peer_id: &str) -> bool {
        if source_peer_id == destination_peer_id {
            return false;
        }
        let merged = DisappearingTimer::stricter(
            self.timer_for(source_peer_id),
            self.timer_for(destination_peer_id),
        );
        self.set_timer(destination_peer_id, merged)
    }

    /// Records deleted plain/thread message tombstones and monotonic `deleted_before` cutoffs
    /// preventing Nostr relay replay resurrection.
    pub fn record_deleted_private_messages(
        &mut self,
        message_ids: &[String],
        thread_messages: &[ThreadTombstone],
        keys: &[String],
        deleted_at_secs: i64,
    ) {
        for id in message_ids {
            if !id.is_empty() && self.deleted_message_id_set.insert(id.clone()) {
                self.deleted_message_ids.push_back(id.clone());
            }
        }
        while self.deleted_message_ids.len() > HISTORY_MAX_DELETED_MESSAGE_IDS {
            if let Some(removed) = self.deleted_message_ids.pop_front() {
                self.deleted_message_id_set.remove(&removed);
            }
        }

        for tomb in thread_messages {
            if !tomb.message_id.is_empty() && self.deleted_thread_message_set.insert(tomb.clone()) {
                self.deleted_thread_messages.push_back(tomb.clone());
            }
        }
        while self.deleted_thread_messages.len() > HISTORY_MAX_DELETED_MESSAGE_IDS {
            if let Some(removed) = self.deleted_thread_messages.pop_front() {
                self.deleted_thread_message_set.remove(&removed);
            }
        }

        for raw_key in keys {
            let key = raw_key.to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            self.deleted_before_by_key
                .entry(key)
                .and_modify(|existing| {
                    if deleted_at_secs > *existing {
                        *existing = deleted_at_secs;
                    }
                })
                .or_insert(deleted_at_secs);
        }
    }

    /// Returns `true` iff `(message_id, peer_id, sender_pubkey, timestamp_secs)` must be
    /// suppressed as previously deleted (thread-isolated for `nostr_` chats).
    pub fn is_deleted_private_message(
        &self,
        message_id: &str,
        peer_id: &str,
        sender_pubkey: Option<&str>,
        timestamp_secs: i64,
    ) -> bool {
        if let Some(thread_id) = scoped_nostr_thread_id(peer_id) {
            if self.deleted_thread_message_set.contains(&ThreadTombstone {
                thread_id: thread_id.to_string(),
                message_id: message_id.to_string(),
            }) {
                return true;
            }
        } else if self.deleted_message_id_set.contains(message_id) {
            return true;
        }
        if let Some(&cutoff) = self
            .deleted_before_by_key
            .get(&peer_id.to_ascii_lowercase())
        {
            if timestamp_secs <= cutoff {
                return true;
            }
        }
        if let Some(pk) = sender_pubkey {
            if let Some(&cutoff) = self.deleted_before_by_key.get(&pk.to_ascii_lowercase()) {
                if timestamp_secs <= cutoff {
                    return true;
                }
            }
        }
        false
    }

    /// Crypto-shred hook for Stealth Mode: clears tombstones while keeping timer preferences.
    pub fn clear_persisted_tombstones(&mut self) {
        self.deleted_message_ids.clear();
        self.deleted_message_id_set.clear();
        self.deleted_thread_messages.clear();
        self.deleted_thread_message_set.clear();
        self.deleted_before_by_key.clear();
    }

    /// Panic-wipe hook: destroys all timers, tombstones, and load flags.
    pub fn wipe(&mut self) {
        self.timers.clear();
        self.active_positive_timer_count = 0;
        self.is_load_in_flight = false;
        self.load_unavailable = false;
        self.clear_persisted_tombstones();
    }
}

/// Prunes a snapshot by disappearing timers, 500-msg/conv cap, 7d tombstone TTL, and 512
/// tombstone cap, returning orphaned remote-media URLs whose cached files can be deleted.
pub fn prune_history_snapshot(snapshot: &HistorySnapshot, now_secs: i64) -> PrunedHistorySnapshot {
    let mut pruned_messages: BTreeMap<String, Vec<HistoryMessageRecord>> = BTreeMap::new();
    let mut valid_unread: Vec<String> = Vec::new();
    let mut valid_first_unread: BTreeMap<String, String> = BTreeMap::new();
    let unread_set: HashSet<&str> = snapshot
        .unread_peer_ids
        .iter()
        .map(String::as_str)
        .collect();
    let mut dropped_messages: Vec<&HistoryMessageRecord> = Vec::new();

    for (raw_peer_id, messages) in &snapshot.messages_by_peer_id {
        let timer = snapshot
            .timers_by_peer_id
            .get(raw_peer_id)
            .copied()
            .unwrap_or(DisappearingTimer::Off);
        if timer == DisappearingTimer::Ephemeral {
            dropped_messages.extend(messages.iter());
            continue;
        }
        let retained = filter_messages_by_timer(messages, timer, now_secs);
        if retained.len() < messages.len() {
            let kept_ids: HashSet<&str> = retained.iter().map(|m| m.id.as_str()).collect();
            for m in messages {
                if !kept_ids.contains(m.id.as_str()) {
                    dropped_messages.push(m);
                }
            }
        }
        if retained.is_empty() {
            continue;
        }
        let bounded = if retained.len() > HISTORY_MAX_MESSAGES_PER_CONVERSATION {
            let overflow = retained.len() - HISTORY_MAX_MESSAGES_PER_CONVERSATION;
            let overflow_ids: HashSet<&str> =
                retained[..overflow].iter().map(|m| m.id.as_str()).collect();
            for m in messages {
                if overflow_ids.contains(m.id.as_str()) {
                    dropped_messages.push(m);
                }
            }
            retained[overflow..].to_vec()
        } else {
            retained
        };

        if unread_set.contains(raw_peer_id.as_str()) {
            valid_unread.push(raw_peer_id.clone());
            if let Some(anchor) = snapshot.first_unread_message_id_by_peer_id.get(raw_peer_id) {
                if bounded.iter().any(|m| &m.id == anchor) {
                    valid_first_unread.insert(raw_peer_id.clone(), anchor.clone());
                }
            }
        }
        pruned_messages.insert(raw_peer_id.clone(), bounded);
    }

    // Collect orphaned remote-media descriptors not referenced by any surviving message
    let mut orphaned_remote_media = Vec::new();
    if !dropped_messages.is_empty() {
        let mut surviving_keys = HashSet::new();
        for msgs in pruned_messages.values() {
            for m in msgs {
                if let Some(desc) = RemoteMediaDescriptor::parse(&m.content) {
                    surviving_keys.insert((desc.cipher_sha256, desc.plain_sha256, desc.url));
                }
            }
        }
        let mut seen_orphans = HashSet::new();
        for m in dropped_messages {
            if let Some(desc) = RemoteMediaDescriptor::parse(&m.content) {
                let key = (
                    desc.cipher_sha256.clone(),
                    desc.plain_sha256.clone(),
                    desc.url.clone(),
                );
                if !surviving_keys.contains(&key) && seen_orphans.insert(key) {
                    orphaned_remote_media.push(desc);
                }
            }
        }
    }

    let mut active_timers: BTreeMap<String, DisappearingTimer> = BTreeMap::new();
    for (k, &v) in &snapshot.timers_by_peer_id {
        if v != DisappearingTimer::Off {
            active_timers.insert(k.clone(), v);
        }
    }
    let mut kept_keys: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &snapshot.nostr_key_mapping {
        if pruned_messages.contains_key(k) {
            kept_keys.insert(k.clone(), v.clone());
        }
    }
    let mut kept_geo: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &snapshot.geo_dm_geohash_by_peer_id {
        if pruned_messages.contains_key(k) {
            kept_geo.insert(k.clone(), v.clone());
        }
    }
    let kept_pubkeys: HashSet<String> =
        kept_keys.values().map(|v| v.to_ascii_lowercase()).collect();
    let mut kept_wire_modes: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &snapshot.nostr_wire_modes_by_pubkey {
        if kept_pubkeys.contains(&k.to_ascii_lowercase()) {
            kept_wire_modes.insert(k.clone(), v.clone());
        }
    }

    let mut plain_ids: HashSet<&str> = HashSet::new();
    let mut ids_by_thread: HashMap<&str, HashSet<&str>> = HashMap::new();
    let mut all_ids: HashSet<&str> = HashSet::new();
    for (peer_id, msgs) in &pruned_messages {
        let is_scoped = scoped_nostr_thread_id(peer_id).is_some();
        let mut entry = if is_scoped {
            Some(ids_by_thread.entry(peer_id.as_str()).or_default())
        } else {
            None
        };
        for m in msgs {
            all_ids.insert(m.id.as_str());
            if let Some(ref mut set) = entry {
                set.insert(m.id.as_str());
            } else {
                plain_ids.insert(m.id.as_str());
            }
        }
    }

    let kept_sent_reads: Vec<String> = snapshot
        .sent_read_receipts
        .iter()
        .filter(|id| plain_ids.contains(id.as_str()))
        .cloned()
        .collect();
    let kept_withheld_reads: Vec<String> = snapshot
        .withheld_read_receipts
        .iter()
        .filter(|id| plain_ids.contains(id.as_str()))
        .cloned()
        .collect();
    let kept_scoped_reads: Vec<ScopedReadReceipt> = snapshot
        .scoped_read_receipts
        .iter()
        .filter(|r| {
            ids_by_thread
                .get(r.thread_id.as_str())
                .is_some_and(|set| set.contains(r.message_id.as_str()))
        })
        .cloned()
        .collect();
    let kept_scoped_withheld: Vec<ScopedReadReceipt> = snapshot
        .scoped_withheld_read_receipts
        .iter()
        .filter(|r| {
            ids_by_thread
                .get(r.thread_id.as_str())
                .is_some_and(|set| set.contains(r.message_id.as_str()))
        })
        .cloned()
        .collect();

    let mut kept_handoff_acks: Vec<String> = snapshot
        .pending_push_handoff_ack_ids
        .iter()
        .filter(|id| all_ids.contains(id.as_str()))
        .cloned()
        .collect();
    if kept_handoff_acks.len() > HISTORY_MAX_PENDING_PUSH_HANDOFF_ACKS {
        let drop_n = kept_handoff_acks.len() - HISTORY_MAX_PENDING_PUSH_HANDOFF_ACKS;
        kept_handoff_acks.drain(..drop_n);
    }

    let tombstone_cutoff = now_secs.saturating_sub(HISTORY_DELETED_TOMBSTONE_TTL_SECS);
    let mut kept_deleted_before: BTreeMap<String, i64> = BTreeMap::new();
    for (k, &v) in &snapshot.deleted_before_by_key {
        if v >= tombstone_cutoff {
            kept_deleted_before.insert(k.clone(), v);
        }
    }
    let kept_deleted_ids = if snapshot.deleted_message_ids.len() > HISTORY_MAX_DELETED_MESSAGE_IDS {
        snapshot.deleted_message_ids
            [snapshot.deleted_message_ids.len() - HISTORY_MAX_DELETED_MESSAGE_IDS..]
            .to_vec()
    } else {
        snapshot.deleted_message_ids.clone()
    };
    let kept_deleted_thread =
        if snapshot.deleted_thread_messages.len() > HISTORY_MAX_DELETED_MESSAGE_IDS {
            snapshot.deleted_thread_messages
                [snapshot.deleted_thread_messages.len() - HISTORY_MAX_DELETED_MESSAGE_IDS..]
                .to_vec()
        } else {
            snapshot.deleted_thread_messages.clone()
        };

    PrunedHistorySnapshot {
        snapshot: HistorySnapshot {
            version: HISTORY_SNAPSHOT_VERSION,
            messages_by_peer_id: pruned_messages,
            timers_by_peer_id: active_timers,
            unread_peer_ids: valid_unread,
            first_unread_message_id_by_peer_id: valid_first_unread,
            nostr_key_mapping: kept_keys,
            geo_dm_geohash_by_peer_id: kept_geo,
            nostr_wire_modes_by_pubkey: kept_wire_modes,
            sent_read_receipts: kept_sent_reads,
            withheld_read_receipts: kept_withheld_reads,
            scoped_read_receipts: kept_scoped_reads,
            scoped_withheld_read_receipts: kept_scoped_withheld,
            pending_push_handoff_ack_ids: kept_handoff_acks,
            deleted_message_ids: kept_deleted_ids,
            deleted_thread_messages: kept_deleted_thread,
            deleted_before_by_key: kept_deleted_before,
        },
        orphaned_remote_media,
    }
}

/// Reconciles an on-disk snapshot with a live in-memory snapshot (e.g. after protected-data
/// unlock recovery), applying monotonic stricter timers, unioned tombstones, delivery-rank
/// upgrades, and final pruning.
pub fn merge_history_snapshots(
    disk: Option<&HistorySnapshot>,
    live: &HistorySnapshot,
    live_timers: &HashMap<String, DisappearingTimer>,
    now_secs: i64,
) -> PrunedHistorySnapshot {
    let empty_disk = HistorySnapshot::default();
    let disk = disk.unwrap_or(&empty_disk);

    let mut timers: BTreeMap<String, DisappearingTimer> = BTreeMap::new();
    for (k, &t) in live_timers {
        if t != DisappearingTimer::Off {
            timers.insert(k.clone(), t);
        }
    }
    for (k, &t) in &disk.timers_by_peer_id {
        if t != DisappearingTimer::Off {
            let cur = timers.get(k).copied().unwrap_or(DisappearingTimer::Off);
            timers.insert(k.clone(), DisappearingTimer::stricter(cur, t));
        }
    }
    for (k, &t) in &live.timers_by_peer_id {
        if t != DisappearingTimer::Off {
            let cur = timers.get(k).copied().unwrap_or(DisappearingTimer::Off);
            timers.insert(k.clone(), DisappearingTimer::stricter(cur, t));
        }
    }

    let mut merged_keys = disk.nostr_key_mapping.clone();
    for (k, v) in &live.nostr_key_mapping {
        merged_keys.insert(k.clone(), v.clone());
    }
    let mut merged_geo = disk.geo_dm_geohash_by_peer_id.clone();
    for (k, v) in &live.geo_dm_geohash_by_peer_id {
        merged_geo.insert(k.clone(), v.clone());
    }
    let mut merged_modes = disk.nostr_wire_modes_by_pubkey.clone();
    for (k, v) in &live.nostr_wire_modes_by_pubkey {
        merged_modes.insert(k.clone(), v.clone());
    }

    let mut seen_del_ids = HashSet::new();
    let mut merged_del_ids = Vec::new();
    for id in disk
        .deleted_message_ids
        .iter()
        .chain(live.deleted_message_ids.iter())
    {
        if !id.is_empty() && seen_del_ids.insert(id.clone()) {
            merged_del_ids.push(id.clone());
        }
    }

    let mut merged_del_before: BTreeMap<String, i64> = BTreeMap::new();
    for (k, &v) in disk
        .deleted_before_by_key
        .iter()
        .chain(live.deleted_before_by_key.iter())
    {
        let norm = k.to_ascii_lowercase();
        merged_del_before
            .entry(norm)
            .and_modify(|cur| *cur = (*cur).max(v))
            .or_insert(v);
    }

    let mut seen_thread_tombs = HashSet::new();
    let mut merged_thread_tombs = Vec::new();
    for t in disk
        .deleted_thread_messages
        .iter()
        .chain(live.deleted_thread_messages.iter())
    {
        if seen_thread_tombs.insert(t.clone()) {
            merged_thread_tombs.push(t.clone());
        }
    }

    let mut all_peers: BTreeSet<&String> = BTreeSet::new();
    for k in disk
        .messages_by_peer_id
        .keys()
        .chain(live.messages_by_peer_id.keys())
    {
        all_peers.insert(k);
    }
    let mut merged_messages: BTreeMap<String, Vec<HistoryMessageRecord>> = BTreeMap::new();
    let mut tombstoned_messages: Vec<HistoryMessageRecord> = Vec::new();

    for raw_id in all_peers {
        let thread_id = scoped_nostr_thread_id(raw_id);
        let peer_cutoff = merged_del_before.get(&raw_id.to_ascii_lowercase()).copied();
        let pubkey_cutoff = merged_keys
            .get(raw_id)
            .and_then(|pk| merged_del_before.get(&pk.to_ascii_lowercase()).copied());

        let mut by_id: HashMap<String, HistoryMessageRecord> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        let disk_msgs = disk
            .messages_by_peer_id
            .get(raw_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let live_msgs = live
            .messages_by_peer_id
            .get(raw_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        for msg in disk_msgs.iter().chain(live_msgs.iter()) {
            if let Some(tid) = thread_id {
                if seen_thread_tombs.contains(&ThreadTombstone {
                    thread_id: tid.to_string(),
                    message_id: msg.id.clone(),
                }) {
                    tombstoned_messages.push(msg.clone());
                    continue;
                }
            } else if seen_del_ids.contains(&msg.id) {
                tombstoned_messages.push(msg.clone());
                continue;
            }
            if peer_cutoff.is_some_and(|c| msg.timestamp_secs <= c) {
                tombstoned_messages.push(msg.clone());
                continue;
            }
            if pubkey_cutoff.is_some_and(|c| msg.timestamp_secs <= c) {
                tombstoned_messages.push(msg.clone());
                continue;
            }
            if let Some(existing) = by_id.get_mut(&msg.id) {
                if msg.delivery_rank > existing.delivery_rank {
                    existing.delivery_rank = msg.delivery_rank;
                }
            } else {
                order.push(msg.id.clone());
                by_id.insert(msg.id.clone(), msg.clone());
            }
        }
        let mut indexed: Vec<(usize, HistoryMessageRecord)> = order
            .into_iter()
            .filter_map(|id| by_id.remove(&id))
            .enumerate()
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut indexed, |(ia, a), (ib, b)| {
            a.timestamp_secs
                .cmp(&b.timestamp_secs)
                .then_with(|| ia.cmp(ib))
        });
        let retained: Vec<HistoryMessageRecord> = indexed.into_iter().map(|(_, m)| m).collect();
        if !retained.is_empty() {
            merged_messages.insert(raw_id.clone(), retained);
        }
    }

    let mut unread_set: BTreeSet<&String> = BTreeSet::new();
    for id in disk
        .unread_peer_ids
        .iter()
        .chain(live.unread_peer_ids.iter())
    {
        if merged_messages.contains_key(id) {
            unread_set.insert(id);
        }
    }
    let merged_unread: Vec<String> = unread_set.into_iter().cloned().collect();

    let mut merged_first_unread = BTreeMap::new();
    for raw_id in &merged_unread {
        let ordered = merged_messages
            .get(raw_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let d_anc = disk.first_unread_message_id_by_peer_id.get(raw_id);
        let l_anc = live.first_unread_message_id_by_peer_id.get(raw_id);
        let d_idx = d_anc.and_then(|id| ordered.iter().position(|m| &m.id == id));
        let l_idx = l_anc.and_then(|id| ordered.iter().position(|m| &m.id == id));
        match (d_idx, l_idx) {
            (Some(di), Some(li)) => {
                if let Some(chosen) = if di <= li { d_anc } else { l_anc } {
                    merged_first_unread.insert(raw_id.clone(), chosen.clone());
                }
            }
            (Some(_), None) => {
                if let Some(d) = d_anc {
                    merged_first_unread.insert(raw_id.clone(), d.clone());
                }
            }
            (None, Some(_)) => {
                if let Some(l) = l_anc {
                    merged_first_unread.insert(raw_id.clone(), l.clone());
                }
            }
            (None, None) => {}
        }
    }

    let union_strings = |a: &[String], b: &[String]| -> Vec<String> {
        let mut set = BTreeSet::new();
        for item in a.iter().chain(b.iter()) {
            set.insert(item.clone());
        }
        set.into_iter().collect()
    };
    let union_scoped =
        |a: &[ScopedReadReceipt], b: &[ScopedReadReceipt]| -> Vec<ScopedReadReceipt> {
            let mut set = BTreeSet::new();
            for item in a.iter().chain(b.iter()) {
                set.insert(item.clone());
            }
            set.into_iter().collect()
        };

    let merged = HistorySnapshot {
        version: HISTORY_SNAPSHOT_VERSION,
        messages_by_peer_id: merged_messages,
        timers_by_peer_id: timers,
        unread_peer_ids: merged_unread,
        first_unread_message_id_by_peer_id: merged_first_unread,
        nostr_key_mapping: merged_keys,
        geo_dm_geohash_by_peer_id: merged_geo,
        nostr_wire_modes_by_pubkey: merged_modes,
        sent_read_receipts: union_strings(&disk.sent_read_receipts, &live.sent_read_receipts),
        withheld_read_receipts: union_strings(
            &disk.withheld_read_receipts,
            &live.withheld_read_receipts,
        ),
        scoped_read_receipts: union_scoped(&disk.scoped_read_receipts, &live.scoped_read_receipts),
        scoped_withheld_read_receipts: union_scoped(
            &disk.scoped_withheld_read_receipts,
            &live.scoped_withheld_read_receipts,
        ),
        pending_push_handoff_ack_ids: union_strings(
            &disk.pending_push_handoff_ack_ids,
            &live.pending_push_handoff_ack_ids,
        ),
        deleted_message_ids: merged_del_ids,
        deleted_thread_messages: merged_thread_tombs,
        deleted_before_by_key: merged_del_before,
    };
    let mut pruned = prune_history_snapshot(&merged, now_secs);
    if !tombstoned_messages.is_empty() {
        let mut surviving_keys = HashSet::new();
        for msgs in pruned.snapshot.messages_by_peer_id.values() {
            for m in msgs {
                if let Some(desc) = RemoteMediaDescriptor::parse(&m.content) {
                    surviving_keys.insert((desc.cipher_sha256, desc.plain_sha256, desc.url));
                }
            }
        }
        let mut seen_orphans: HashSet<(String, String, String)> = pruned
            .orphaned_remote_media
            .iter()
            .map(|d| {
                (
                    d.cipher_sha256.clone(),
                    d.plain_sha256.clone(),
                    d.url.clone(),
                )
            })
            .collect();
        for m in tombstoned_messages {
            if let Some(desc) = RemoteMediaDescriptor::parse(&m.content) {
                let key = (
                    desc.cipher_sha256.clone(),
                    desc.plain_sha256.clone(),
                    desc.url.clone(),
                );
                if !surviving_keys.contains(&key) && seen_orphans.insert(key) {
                    pruned.orphaned_remote_media.push(desc);
                }
            }
        }
    }
    pruned
}

/// Moves legacy `nostr_<pubkey16>` location-DM threads (those with a `geo_dm_geohash_by_peer_id`
/// binding) to their geohash-scoped thread key so account and location identities never collide.
pub fn migrate_legacy_location_threads<F>(
    snapshot: &HistorySnapshot,
    geohash_peer_id_fn: F,
) -> HistorySnapshot
where
    F: Fn(&str, &str) -> String,
{
    let mut moved = snapshot.clone();
    let entries: Vec<(String, String)> = snapshot
        .geo_dm_geohash_by_peer_id
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    for (raw_peer_id, geohash) in entries {
        let Some(pubkey) = moved.nostr_key_mapping.get(&raw_peer_id).cloned() else {
            continue;
        };
        let prefix: String = pubkey.to_ascii_lowercase().chars().take(16).collect();
        let legacy_key = format!("nostr_{prefix}");
        if raw_peer_id != legacy_key {
            continue;
        }
        let dest = geohash_peer_id_fn(&pubkey, &geohash);
        if dest == raw_peer_id {
            continue;
        }
        if let Some(msgs) = moved.messages_by_peer_id.remove(&raw_peer_id) {
            let rekeyed: Vec<HistoryMessageRecord> = msgs
                .into_iter()
                .map(|mut m| {
                    if m.sender_peer_id == raw_peer_id {
                        m.sender_peer_id = dest.clone();
                    }
                    m
                })
                .collect();
            let entry = moved.messages_by_peer_id.entry(dest.clone()).or_default();
            let mut seen: HashSet<String> = entry.iter().map(|m| m.id.clone()).collect();
            for m in rekeyed {
                if seen.insert(m.id.clone()) {
                    entry.push(m);
                }
            }
            let mut indexed: Vec<(usize, HistoryMessageRecord)> =
                entry.drain(..).enumerate().collect();
            bitchat_wire::compact_sort_unstable_by(&mut indexed, |(ia, a), (ib, b)| {
                a.timestamp_secs
                    .cmp(&b.timestamp_secs)
                    .then_with(|| ia.cmp(ib))
            });
            *entry = indexed.into_iter().map(|(_, m)| m).collect();
        }
        if let Some(timer) = moved.timers_by_peer_id.remove(&raw_peer_id) {
            let cur = moved
                .timers_by_peer_id
                .get(&dest)
                .copied()
                .unwrap_or(DisappearingTimer::Off);
            moved
                .timers_by_peer_id
                .insert(dest.clone(), DisappearingTimer::stricter(cur, timer));
        }
        if moved.unread_peer_ids.iter().any(|u| u == &raw_peer_id) {
            moved
                .unread_peer_ids
                .retain(|u| u != &raw_peer_id && u != &dest);
            moved.unread_peer_ids.push(dest.clone());
        }
        if let Some(pk) = moved.nostr_key_mapping.remove(&raw_peer_id) {
            moved.nostr_key_mapping.insert(dest.clone(), pk);
        }
        if let Some(gh) = moved.geo_dm_geohash_by_peer_id.remove(&raw_peer_id) {
            moved.geo_dm_geohash_by_peer_id.insert(dest.clone(), gh);
        }
        if let Some(cutoff) = moved.deleted_before_by_key.remove(&raw_peer_id) {
            moved
                .deleted_before_by_key
                .entry(dest.clone())
                .and_modify(|c| *c = (*c).max(cutoff))
                .or_insert(cutoff);
        }
        if let Some(anchor) = moved
            .first_unread_message_id_by_peer_id
            .remove(&raw_peer_id)
        {
            moved
                .first_unread_message_id_by_peer_id
                .entry(dest.clone())
                .or_insert(anchor);
        }
        let mut seen_tombs = HashSet::new();
        for tomb in &mut moved.deleted_thread_messages {
            if tomb.thread_id == raw_peer_id {
                tomb.thread_id = dest.clone();
            }
        }
        moved
            .deleted_thread_messages
            .retain(|t| seen_tombs.insert(t.clone()));

        let mut seen_reads = HashSet::new();
        for rr in &mut moved.scoped_read_receipts {
            if rr.thread_id == raw_peer_id {
                rr.thread_id = dest.clone();
            }
        }
        moved
            .scoped_read_receipts
            .retain(|r| seen_reads.insert(r.clone()));

        let mut seen_withheld = HashSet::new();
        for rr in &mut moved.scoped_withheld_read_receipts {
            if rr.thread_id == raw_peer_id {
                rr.thread_id = dest.clone();
            }
        }
        moved
            .scoped_withheld_read_receipts
            .retain(|r| seen_withheld.insert(r.clone()));
    }
    moved
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disappearing_timers_fail_closed_and_thread_isolated_tombstones() {
        let mut policy = HistoryPolicyState::new();
        policy.set_load_state(true, false);
        // Fail closed while load is in flight!
        assert!(policy.requires_memory_only_media("peer_a"));
        policy.set_load_state(false, false);
        assert!(!policy.requires_memory_only_media("peer_a"));

        assert!(policy.set_timer("peer_a", DisappearingTimer::Ephemeral));
        assert!(policy.requires_memory_only_media("peer_a"));

        // Migrating keeps stricter timer (Ephemeral > Hours24 > Days7 > Off)
        policy.set_timer("peer_b", DisappearingTimer::Days7);
        policy.migrate_timer("peer_a", "peer_b");
        assert_eq!(policy.timer_for("peer_b"), DisappearingTimer::Ephemeral);
        assert_eq!(policy.active_positive_timer_count(), 0);

        // Thread-scoped deletion isolates `nostr_` chats from each other and from plain threads
        policy.record_deleted_private_messages(
            &["m-plain".into()],
            &[ThreadTombstone {
                thread_id: "nostr_aaa".into(),
                message_id: "m-shared".into(),
            }],
            &["peer_cut".into()],
            5_000,
        );
        assert!(policy.is_deleted_private_message("m-shared", "nostr_aaa", None, 6_000));
        assert!(!policy.is_deleted_private_message("m-shared", "nostr_bbb", None, 6_000));
        assert!(!policy.is_deleted_private_message("m-shared", "mesh_peer", None, 6_000));
        assert!(policy.is_deleted_private_message("m-plain", "mesh_peer", None, 6_000));
        assert!(!policy.is_deleted_private_message("m-plain", "nostr_aaa", None, 6_000));
        assert!(policy.is_deleted_private_message("any", "peer_cut", None, 5_000));
        assert!(!policy.is_deleted_private_message("any", "peer_cut", None, 5_001));
    }

    #[test]
    fn snapshot_pruning_collects_orphans_and_merge_blocks_resurrection() {
        let now = 200_000i64;
        let mut disk = HistorySnapshot::default();
        disk.timers_by_peer_id
            .insert("p1".into(), DisappearingTimer::Hours24);
        disk.messages_by_peer_id.insert(
            "p1".into(),
            vec![
                HistoryMessageRecord {
                    id: "old".into(),
                    sender_peer_id: "p1".into(),
                    content: "old msg".into(),
                    timestamp_secs: now - 100_000,
                    delivery_rank: 1,
                },
                HistoryMessageRecord {
                    id: "fresh".into(),
                    sender_peer_id: "p1".into(),
                    content: "fresh msg".into(),
                    timestamp_secs: now - 100,
                    delivery_rank: 1,
                },
            ],
        );

        let mut live = HistorySnapshot::default();
        live.deleted_message_ids.push("fresh".into());
        live.messages_by_peer_id.insert(
            "p1".into(),
            vec![HistoryMessageRecord {
                id: "live-new".into(),
                sender_peer_id: "p1".into(),
                content: "hello".into(),
                timestamp_secs: now - 10,
                delivery_rank: 2,
            }],
        );

        let merged = merge_history_snapshots(Some(&disk), &live, &HashMap::new(), now);
        let msgs = merged.snapshot.messages_by_peer_id.get("p1").unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].id, "live-new");
    }
}
