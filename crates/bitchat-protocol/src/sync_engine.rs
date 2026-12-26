use std::collections::{HashMap, HashSet, VecDeque};

use bitchat_wire::{
    compute_packet_id, gcs_build_filter, gcs_contains_id, gcs_decode_to_sorted_set, gcs_derive_p,
    gcs_estimate_max_elements, max_payload_bytes, public_key_fingerprint_hex, AnnouncementPacket,
    BitchatPacket, FragmentPayload, MessageType, PrekeyBundle, RequestSyncPacket, SyncTypeFlags,
    BROADCAST_RECIPIENT_ID, SIGNATURE_SIZE,
};

use crate::error::ProtocolError;
use crate::graph::PeerIdBytes;
use crate::relay::STANDARD_TIMESTAMP_SKEW_MS;
use crate::security::preflight_announcement_identity;

/// Sliding activity timeout for a pending unicast `REQUEST_SYNC` response window (30 s).
pub const RSR_ACTIVITY_WINDOW_MS: u64 = 30_000;
/// Hard maximum lifetime for a unicast sync response window (300 s, supports multi-fragment sync).
pub const RSR_MAX_RESPONSE_LIFETIME_MS: u64 = 300_000;
/// Fixed window for discovery broadcast `REQUEST_SYNC` responses (30 s).
pub const RSR_BROADCAST_WINDOW_MS: u64 = 30_000;
/// Per-peer sync response rate limit: max 8 responses per 30 s (`REQUEST_SYNC_MANAGER.md`).
pub const SYNC_RESPONSE_MAX_PER_WINDOW: usize = 8;
pub const SYNC_RESPONSE_RATE_WINDOW_MS: u64 = 30_000;

/// Freshness and capacity limits shared across gossip sync & broadcast packet admission.
pub const PUBLIC_MESSAGE_MAX_AGE_MS: u64 = 6 * 60 * 60 * 1_000; // 6 hours
pub const GROUP_MESSAGE_MAX_AGE_MS: u64 = 6 * 60 * 60 * 1_000; // 6 hours
pub const SHORT_PACKET_MAX_AGE_MS: u64 = 15 * 60 * 1_000; // 15 minutes
pub const ANNOUNCE_MAX_CLOCK_SKEW_MS: u64 = 10 * 60 * 1_000; // 10 minutes
pub const STALE_PEER_TIMEOUT_MS: u64 = 180_000; // 3 minutes
pub const HISTORICAL_ANNOUNCE_MAX_AGE_MS: u64 = PUBLIC_MESSAGE_MAX_AGE_MS + STALE_PEER_TIMEOUT_MS;
pub const HISTORICAL_ANNOUNCE_ORPHAN_GRACE_MS: u64 = 30_000;
pub const MAX_ORPHAN_HISTORICAL_ANNOUNCEMENTS: usize = 64;
pub const MAX_UNANNOUNCED_MESSAGE_RETRIES: u32 = 2;
pub const MAX_UNANNOUNCED_TRACKING_ENTRIES: usize = 2_048;

pub const PUBLIC_MESSAGE_MAX_BYTES: usize = 8 * 1024 * 1024;
pub const GROUP_MESSAGE_CAPACITY: usize = 200;
pub const GROUP_MESSAGE_MAX_BYTES: usize = 4 * 1024 * 1024;
pub const FRAGMENT_CAPACITY: usize = 600;
pub const FRAGMENT_MAX_BYTES: usize = 4 * 1024 * 1024;
pub const IOS_FRAGMENT_MAX_BYTES: usize = 1024 * 1024;
pub const FILE_TRANSFER_CAPACITY: usize = 200;
pub const FILE_TRANSFER_MAX_BYTES: usize = 4 * 1024 * 1024;
pub const IOS_FILE_TRANSFER_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Board posts have a store of their own so that no other type can evict them.
pub const BOARD_POST_CAPACITY: usize = 200;
/// Distinct prekey-bundle owners retained (one newest bundle each).
pub const PREKEY_BUNDLE_CAPACITY: usize = 200;
pub const PREKEY_BUNDLE_MAX_AGE_MS: u64 = 24 * 60 * 60 * 1_000; // 24 hours

// GroupMessageEnvelope cleartext TLV tags & lengths (matches iOS & Android GroupMessagePacketPolicy).
const GROUP_ENV_FIELD_GROUP_ID: u8 = 0x01;
const GROUP_ENV_FIELD_EPOCH: u8 = 0x02;
const GROUP_ENV_FIELD_NONCE: u8 = 0x03;
const GROUP_ENV_FIELD_CIPHERTEXT: u8 = 0x04;
const GROUP_ENV_FIELD_SILENT_TELEMETRY: u8 = 0x05;
const GROUP_ENV_SILENT_TELEMETRY_VALUE: u8 = 0x01;
const GROUP_ENV_GROUP_ID_LEN: usize = 16;
const GROUP_ENV_EPOCH_LEN: usize = 4;
const GROUP_ENV_NONCE_LEN: usize = 12;
const GROUP_ENV_TAG_LEN: usize = 16;

/// Returns `true` when `packet` is addressed to broadcast (absent or all-`0xFF` recipient).
pub fn is_broadcast_packet(packet: &BitchatPacket) -> bool {
    packet
        .recipient_id
        .as_deref()
        .is_none_or(|r| r == BROADCAST_RECIPIENT_ID.as_slice())
}

/// Maximum retention age in milliseconds for public broadcast packets of `packet_type`.
pub const fn broadcast_max_age_ms(packet_type: u8) -> Option<u64> {
    match MessageType::from_u8(packet_type) {
        Some(MessageType::Message) => Some(PUBLIC_MESSAGE_MAX_AGE_MS),
        Some(MessageType::GroupMessage) => Some(GROUP_MESSAGE_MAX_AGE_MS),
        Some(MessageType::Fragment | MessageType::FileTransfer) => Some(SHORT_PACKET_MAX_AGE_MS),
        _ => None,
    }
}

/// Returns `true` when `packet` is within the allowed broadcast freshness window
/// (or is not a broadcast packet subject to broadcast age bounds).
pub fn is_fresh_broadcast_packet(packet: &BitchatPacket, now_ms: u64) -> bool {
    if !is_broadcast_packet(packet) {
        return true;
    }
    let Some(max_age) = broadcast_max_age_ms(packet.packet_type) else {
        return true;
    };
    if packet.timestamp > i64::MAX as u64 {
        return false;
    }
    let max_future = now_ms.saturating_add(STANDARD_TIMESTAMP_SKEW_MS);
    let min_past = now_ms.saturating_sub(max_age);
    packet.timestamp <= max_future && packet.timestamp >= min_past
}

fn is_fresh_prekey_bundle(packet: &BitchatPacket, now_ms: u64) -> bool {
    packet.timestamp <= now_ms.saturating_add(STANDARD_TIMESTAMP_SKEW_MS)
        && now_ms.saturating_sub(packet.timestamp) <= PREKEY_BUNDLE_MAX_AGE_MS
}

/// Whether a stored non-announce packet may still be advertised or served.
fn is_servable(packet: &BitchatPacket, now_ms: u64) -> bool {
    if packet.packet_type == MessageType::PrekeyBundle.as_u8() {
        is_fresh_prekey_bundle(packet, now_ms)
    } else {
        is_fresh_broadcast_packet(packet, now_ms)
    }
}

/// Wall-clock timestamp (ms) after which a broadcast packet is no longer fresh.
pub fn broadcast_packet_expires_at_ms(packet: &BitchatPacket) -> Option<u64> {
    let max_age = broadcast_max_age_ms(packet.packet_type)?;
    if packet.timestamp > i64::MAX as u64 {
        return None;
    }
    Some(
        packet
            .timestamp
            .saturating_add(max_age)
            .min(i64::MAX as u64),
    )
}

/// Validates the cleartext TLV framing of an opaque `GroupMessageEnvelope` without decrypting.
pub fn group_message_has_envelope_shape(payload: &[u8]) -> bool {
    let mut group_id_len: Option<usize> = None;
    let mut epoch_len: Option<usize> = None;
    let mut nonce_len: Option<usize> = None;
    let mut ciphertext_len: Option<usize> = None;

    let mut offset = 0usize;
    while offset < payload.len() {
        if offset + 3 > payload.len() {
            return false;
        }
        let tag = payload[offset];
        let len = u16::from_be_bytes([payload[offset + 1], payload[offset + 2]]) as usize;
        offset += 3;
        if len > payload.len() - offset {
            return false;
        }
        match tag {
            GROUP_ENV_FIELD_GROUP_ID => group_id_len = Some(len),
            GROUP_ENV_FIELD_EPOCH => epoch_len = Some(len),
            GROUP_ENV_FIELD_NONCE => nonce_len = Some(len),
            GROUP_ENV_FIELD_CIPHERTEXT => ciphertext_len = Some(len),
            _ => {}
        }
        offset += len;
    }

    group_id_len == Some(GROUP_ENV_GROUP_ID_LEN)
        && epoch_len == Some(GROUP_ENV_EPOCH_LEN)
        && nonce_len == Some(GROUP_ENV_NONCE_LEN)
        && ciphertext_len.is_some_and(|n| n > GROUP_ENV_TAG_LEN)
}

/// Returns `true` when `payload` is a Crew Mode silent-telemetry envelope (`0x05 = 0x01`).
/// Ephemeral silent pins must not be archived in the 6-hour gossip store.
pub fn group_message_is_silent_telemetry(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    let mut is_silent = false;
    let mut offset = 0usize;
    while offset < payload.len() {
        if offset + 3 > payload.len() {
            return false;
        }
        let tag = payload[offset];
        let len = u16::from_be_bytes([payload[offset + 1], payload[offset + 2]]) as usize;
        offset += 3;
        if len > payload.len() - offset {
            return false;
        }
        if tag == GROUP_ENV_FIELD_SILENT_TELEMETRY {
            is_silent = len == 1 && payload[offset] == GROUP_ENV_SILENT_TELEMETRY_VALUE;
        }
        offset += len;
    }
    is_silent
}

/// Returns `true` when an opaque `GROUP_MESSAGE` packet is broadcast, non-empty, fresh (<= 6h,
/// +2m skew), and carries a well-formed `GroupMessageEnvelope` TLV shape.
pub fn group_message_is_acceptable(packet: &BitchatPacket, now_ms: u64) -> bool {
    if !is_broadcast_packet(packet) || packet.payload.is_empty() {
        return false;
    }
    if packet.timestamp > i64::MAX as u64 {
        return false;
    }
    let max_future = now_ms.saturating_add(STANDARD_TIMESTAMP_SKEW_MS);
    let min_past = now_ms.saturating_sub(GROUP_MESSAGE_MAX_AGE_MS);
    packet.timestamp <= max_future
        && packet.timestamp >= min_past
        && group_message_has_envelope_shape(&packet.payload)
}

/// Result of validating an inbound `is_rsr == true` packet (`REQUEST_SYNC_MANAGER.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsrValidation {
    /// Allowed: allowlisted gossip type, not future-dated, matches active sync window.
    Accepted,
    /// Rejected: non-syncable message type or directed non-fragment RSR.
    DisallowedType,
    /// Rejected: future-dated beyond +2 minute skew bound.
    FutureDated,
    /// Rejected: no matching active unicast or discovery broadcast sync request.
    Unsolicited,
}

/// Returns true if `packet_type` is allowlisted for gossip sync / RSR responses.
pub const fn is_gossip_syncable_type(packet_type: u8) -> bool {
    matches!(
        MessageType::from_u8(packet_type),
        Some(
            MessageType::Announce
                | MessageType::Message
                | MessageType::FileTransfer
                | MessageType::BoardPost
                | MessageType::PrekeyBundle
                | MessageType::GroupMessage
        )
    )
}

struct PendingSyncRequest {
    requested_at_ms: u64,
    last_activity_ms: u64,
}

/// Tracks outgoing `REQUEST_SYNC` windows and validates inbound RSR-flagged packets.
#[derive(Default)]
pub struct RequestSyncTracker {
    unicast: HashMap<PeerIdBytes, PendingSyncRequest>,
    last_broadcast_ms: Option<u64>,
}

impl RequestSyncTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_unicast_request(&mut self, peer_id: PeerIdBytes, now_ms: u64) {
        self.unicast.insert(
            peer_id,
            PendingSyncRequest {
                requested_at_ms: now_ms,
                last_activity_ms: now_ms,
            },
        );
    }

    pub fn register_broadcast_request(&mut self, now_ms: u64) {
        self.last_broadcast_ms = Some(now_ms);
    }

    pub fn prune_expired(&mut self, now_ms: u64) {
        self.unicast.retain(|_, req| {
            now_ms.abs_diff(req.last_activity_ms) <= RSR_ACTIVITY_WINDOW_MS
                && now_ms.abs_diff(req.requested_at_ms) <= RSR_MAX_RESPONSE_LIFETIME_MS
        });
        if let Some(ts) = self.last_broadcast_ms {
            if now_ms.abs_diff(ts) > RSR_BROADCAST_WINDOW_MS {
                self.last_broadcast_ms = None;
            }
        }
    }

    /// Validate an inbound RSR packet from `responder_peer_id`.
    ///
    /// For `MessageType::Fragment`, pass the fragment header's `original_type` in
    /// `fragment_original_type` so nested fragments or non-syncable wrapped types are rejected.
    pub fn validate_rsr(
        &mut self,
        responder_peer_id: PeerIdBytes,
        packet: &BitchatPacket,
        fragment_original_type: Option<u8>,
        now_ms: u64,
    ) -> RsrValidation {
        // 1. Check type allowlist (nested fragments and non-syncable types rejected)
        let type_allowed = match MessageType::from_u8(packet.packet_type) {
            Some(MessageType::Fragment) => {
                fragment_original_type.is_some_and(is_gossip_syncable_type)
            }
            Some(_) => {
                // Non-fragment RSR packets must be broadcast (no single-peer recipient)
                let is_directed = !is_broadcast_packet(packet);
                !is_directed && is_gossip_syncable_type(packet.packet_type)
            }
            None => false,
        };
        if !type_allowed {
            return RsrValidation::DisallowedType;
        }

        // 2. Packet MUST carry the outer `is_rsr` flag (matching iOS `RequestSyncManager.swift:65`)
        if !packet.is_rsr {
            return RsrValidation::Unsolicited;
        }

        // 3. Reject future-dated packets beyond +2 min skew
        if packet.timestamp > now_ms.saturating_add(STANDARD_TIMESTAMP_SKEW_MS) {
            return RsrValidation::FutureDated;
        }

        // 4. Check pending unicast window (sliding up to maxResponseLifetime; guard monotonic clock)
        self.prune_expired(now_ms);
        if let Some(req) = self.unicast.get_mut(&responder_peer_id) {
            if now_ms > req.last_activity_ms {
                req.last_activity_ms = now_ms;
            }
            return RsrValidation::Accepted;
        }

        // 5. Check discovery broadcast window
        if let Some(bcast_ts) = self.last_broadcast_ms {
            if now_ms.abs_diff(bcast_ts) <= RSR_BROADCAST_WINDOW_MS {
                return RsrValidation::Accepted;
            }
        }

        RsrValidation::Unsolicited
    }
}

/// Configuration for `GossipSyncEngine`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SyncConfig {
    pub seen_capacity: usize,
    pub gcs_max_bytes: usize,
    pub gcs_target_fpr: f64,
    pub max_announcement_age_ms: u64,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            seen_capacity: 128,
            gcs_max_bytes: 400,
            gcs_target_fpr: 0.01,
            max_announcement_age_ms: STALE_PEER_TIMEOUT_MS,
        }
    }
}

/// Outcome of observing one public packet via `GossipSyncEngine::on_public_packet_seen_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GossipSeenOutcome {
    pub accepted: bool,
    pub cache_invalidated: bool,
    pub archive_dirty: bool,
    pub wake_maintenance: bool,
}

/// Built dependency-closed GCS sync request payload and expiry metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GossipSnapshotPayload {
    pub encoded_payload: Vec<u8>,
    pub earliest_expiry_wall_ms: u64,
    pub included_count: usize,
    pub since_timestamp: Option<u64>,
    pub messages_pruned: bool,
}

/// Planned ordered response for an inbound `REQUEST_SYNC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GossipResponsePlan {
    pub packets: Vec<BitchatPacket>,
    pub messages_pruned: bool,
    pub other_pruned: bool,
}

/// Summary of packets pruned during a maintenance sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GossipPruneResult {
    pub stale_announcements_pruned: usize,
    pub messages_pruned: bool,
    pub other_pruned: bool,
}

/// Signed public messages and their latest key-bearing sender announcements for durable archiving.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GossipArchiveSnapshot {
    pub messages: Vec<BitchatPacket>,
    pub announcements: Vec<BitchatPacket>,
}

/// Result of merging a validated durable archive snapshot back into the in-memory gossip stores.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GossipRestoreResult {
    pub added_count: usize,
    pub retained_messages: Vec<BitchatPacket>,
    pub retained_announcements: Vec<BitchatPacket>,
}

#[derive(Clone)]
struct StoredGossipPacket {
    packet_id: [u8; 16],
    packet: BitchatPacket,
    fragment_stream_id: Option<[u8; 8]>,
}

#[derive(Clone)]
struct StoredHistoricalAnnouncement {
    packet_id: [u8; 16],
    packet: BitchatPacket,
    recorded_at_mono_ms: u64,
}

/// Insertion-ordered packet store matching `LinkedHashMap` FIFO eviction and exact payload-byte accounting.
#[derive(Default)]
struct OrderedPacketStore {
    order: VecDeque<[u8; 16]>,
    map: HashMap<[u8; 16], StoredGossipPacket>,
    total_payload_bytes: usize,
}

impl OrderedPacketStore {
    fn len(&self) -> usize {
        self.map.len()
    }

    fn values(&self) -> std::collections::hash_map::Values<'_, [u8; 16], StoredGossipPacket> {
        self.map.values()
    }

    fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn contains_key(&self, id: &[u8; 16]) -> bool {
        self.map.contains_key(id)
    }

    fn insert(&mut self, entry: StoredGossipPacket) {
        let id = entry.packet_id;
        let new_len = entry.packet.retained_payload_bytes();
        if let Some(prev) = self.map.insert(id, entry) {
            self.total_payload_bytes = self
                .total_payload_bytes
                .saturating_sub(prev.packet.retained_payload_bytes())
                .saturating_add(new_len);
        } else {
            self.order.push_back(id);
            self.total_payload_bytes = self.total_payload_bytes.saturating_add(new_len);
        }
    }

    fn trim_by_count(&mut self, max_count: usize) {
        let cap = max_count.max(1);
        while self.map.len() > cap {
            let Some(oldest_id) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.map.remove(&oldest_id) {
                self.total_payload_bytes = self
                    .total_payload_bytes
                    .saturating_sub(removed.packet.retained_payload_bytes());
            }
        }
    }

    fn trim_by_count_and_bytes(&mut self, max_count: usize, max_bytes: usize) {
        self.trim_by_count(max_count);
        while self.total_payload_bytes > max_bytes {
            let Some(oldest_id) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.map.remove(&oldest_id) {
                self.total_payload_bytes = self
                    .total_payload_bytes
                    .saturating_sub(removed.packet.retained_payload_bytes());
            }
        }
    }

    fn trim_oldest_timestamp(&mut self, max_count: usize) {
        let cap = max_count.max(1);
        if self.map.len() <= cap {
            return;
        }
        let mut by_age: Vec<([u8; 16], u64)> = self
            .map
            .iter()
            .map(|(&id, e)| (id, e.packet.timestamp))
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut by_age, |a, b| {
            a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0))
        });
        let drop_count = self.map.len() - cap;
        for (id, _) in by_age.into_iter().take(drop_count) {
            if let Some(removed) = self.map.remove(&id) {
                self.total_payload_bytes = self
                    .total_payload_bytes
                    .saturating_sub(removed.packet.retained_payload_bytes());
            }
        }
        self.order.retain(|id| self.map.contains_key(id));
    }

    fn retain<F>(&mut self, mut keep: F) -> bool
    where
        F: FnMut(&StoredGossipPacket) -> bool,
    {
        let before = self.map.len();
        let mut removed_bytes = 0usize;
        self.map.retain(|_, entry| {
            let k = keep(entry);
            if !k {
                removed_bytes = removed_bytes.saturating_add(entry.packet.retained_payload_bytes());
            }
            k
        });
        if self.map.len() != before {
            self.total_payload_bytes = self.total_payload_bytes.saturating_sub(removed_bytes);
            self.order.retain(|id| self.map.contains_key(id));
            true
        } else {
            false
        }
    }

    fn clear(&mut self) -> bool {
        let had_any = !self.map.is_empty();
        self.order.clear();
        self.map.clear();
        self.total_payload_bytes = 0;
        had_any
    }

    fn iter(&self) -> impl Iterator<Item = &StoredGossipPacket> {
        self.order.iter().filter_map(|id| self.map.get(id))
    }

    fn take_all_ordered(&mut self) -> Vec<StoredGossipPacket> {
        let mut out = Vec::with_capacity(self.map.len());
        while let Some(id) = self.order.pop_front() {
            if let Some(entry) = self.map.remove(&id) {
                out.push(entry);
            }
        }
        self.total_payload_bytes = 0;
        out
    }
}

/// Sans-I/O gossip synchronization engine managing per-type stored public packets,
/// historical key-bearing announcements, dependency-closed GCS filter construction,
/// `REQUEST_SYNC` handling (with rate limiting, unannounced retry caps & targeted fragment resync),
/// and `RequestSyncTracker` attribution.
pub struct GossipSyncEngine {
    local_peer_id: PeerIdBytes,
    config: SyncConfig,
    latest_announcements: HashMap<PeerIdBytes, StoredGossipPacket>,
    historical_announcements: HashMap<PeerIdBytes, StoredHistoricalAnnouncement>,
    messages: OrderedPacketStore,
    group_messages: OrderedPacketStore,
    fragments: OrderedPacketStore,
    file_transfers: OrderedPacketStore,
    board_posts: OrderedPacketStore,
    /// Newest bundle per owner, keyed by the Noise static key inside the bundle.
    prekey_bundles: HashMap<[u8; 32], StoredGossipPacket>,
    tracker: RequestSyncTracker,
    response_history: HashMap<PeerIdBytes, VecDeque<u64>>,
    unannounced_serve_order: VecDeque<(PeerIdBytes, [u8; 16])>,
    unannounced_serve_counts: HashMap<(PeerIdBytes, [u8; 16]), (u32, PeerIdBytes)>,
}

impl GossipSyncEngine {
    pub fn new(local_peer_id: PeerIdBytes, config: SyncConfig) -> Self {
        Self {
            local_peer_id,
            config,
            latest_announcements: HashMap::new(),
            historical_announcements: HashMap::new(),
            messages: OrderedPacketStore::default(),
            group_messages: OrderedPacketStore::default(),
            fragments: OrderedPacketStore::default(),
            file_transfers: OrderedPacketStore::default(),
            board_posts: OrderedPacketStore::default(),
            prekey_bundles: HashMap::new(),
            tracker: RequestSyncTracker::new(),
            response_history: HashMap::new(),
            unannounced_serve_order: VecDeque::new(),
            unannounced_serve_counts: HashMap::new(),
        }
    }

    pub fn tracker(&self) -> &RequestSyncTracker {
        &self.tracker
    }

    pub fn tracker_mut(&mut self) -> &mut RequestSyncTracker {
        &mut self.tracker
    }

    pub fn is_empty(&self) -> bool {
        self.latest_announcements.is_empty()
            && self.historical_announcements.is_empty()
            && self.messages.is_empty()
            && self.group_messages.is_empty()
            && self.fragments.is_empty()
            && self.file_transfers.is_empty()
            && self.board_posts.is_empty()
            && self.prekey_bundles.is_empty()
    }

    pub fn has_fresh_media_candidates(&self, wall_now_ms: u64) -> bool {
        self.fragments
            .iter()
            .any(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms))
            || self
                .file_transfers
                .iter()
                .any(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms))
    }

    /// Stores `packet` as the newest prekey bundle of the owner named inside it.
    ///
    /// Keying by owner instead of the unauthenticated packet sender means one bundle re-broadcast
    /// under many sender IDs still occupies one slot. Once `PREKEY_BUNDLE_CAPACITY` owners are
    /// known, new owners are refused rather than evicting known ones. The caller must have
    /// verified the bundle signature.
    fn store_prekey_bundle(&mut self, packet_id: [u8; 16], packet: BitchatPacket) -> bool {
        let Ok(bundle) = PrekeyBundle::decode(&packet.payload) else {
            return false;
        };
        let owner = bundle.noise_static_public_key;
        match self.prekey_bundles.get(&owner) {
            Some(existing) if existing.packet.timestamp >= packet.timestamp => return false,
            None if self.prekey_bundles.len() >= PREKEY_BUNDLE_CAPACITY => return false,
            _ => {}
        }
        self.prekey_bundles.insert(
            owner,
            StoredGossipPacket {
                packet_id,
                packet,
                fragment_stream_id: None,
            },
        );
        true
    }

    /// Archive an observed public/broadcast gossip packet without wall-clock freshness filtering
    /// (backwards-compatible entry point used by iOS-style and synthetic-timestamp callers).
    pub fn on_public_packet_seen(&mut self, packet: BitchatPacket) -> bool {
        let Some(msg_type) = MessageType::from_u8(packet.packet_type) else {
            return false;
        };

        // Directed non-fragment packets are never gossip-archived
        if !is_broadcast_packet(&packet) {
            return false;
        }

        let packet_id = compute_packet_id(&packet);

        if msg_type == MessageType::PrekeyBundle {
            return self.store_prekey_bundle(packet_id, packet);
        }

        if msg_type == MessageType::Announce {
            let Ok(sender) = PeerIdBytes::try_from(packet.sender_id.as_slice()) else {
                return false;
            };
            if let Some(prev) = self.latest_announcements.get(&sender) {
                if prev.packet.timestamp > packet.timestamp {
                    return false;
                }
            }
            self.latest_announcements.insert(
                sender,
                StoredGossipPacket {
                    packet_id,
                    packet,
                    fragment_stream_id: None,
                },
            );
            self.enforce_announcement_capacity(self.config.seen_capacity);
            return true;
        }

        let fragment_stream_id = if msg_type == MessageType::Fragment {
            let Ok(frag) = FragmentPayload::decode(&packet.payload) else {
                return false;
            };
            if !is_gossip_syncable_type(frag.original_type) {
                return false;
            }
            Some(frag.fragment_id)
        } else if is_gossip_syncable_type(packet.packet_type) {
            None
        } else {
            return false;
        };

        let entry = StoredGossipPacket {
            packet_id,
            packet,
            fragment_stream_id,
        };
        let cap = self.config.seen_capacity.max(1);
        match msg_type {
            MessageType::Message => {
                self.messages.insert(entry);
                self.messages.trim_oldest_timestamp(cap);
            }
            MessageType::GroupMessage => {
                self.group_messages.insert(entry);
                self.group_messages.trim_oldest_timestamp(cap);
            }
            MessageType::Fragment => {
                self.fragments.insert(entry);
                self.fragments.trim_oldest_timestamp(cap);
            }
            MessageType::FileTransfer => {
                self.file_transfers.insert(entry);
                self.file_transfers.trim_oldest_timestamp(cap);
            }
            _ => {
                self.board_posts.insert(entry);
                self.board_posts.trim_oldest_timestamp(BOARD_POST_CAPACITY);
            }
        }
        true
    }

    /// Archive an observed public/broadcast gossip packet with full freshness, clock-skew,
    /// per-type byte/count caps, silent-telemetry exclusion, and historical key-bearing
    /// announcement tracking.
    pub fn on_public_packet_seen_at(
        &mut self,
        packet: BitchatPacket,
        wall_now_ms: u64,
        mono_now_ms: u64,
        seen_capacity_override: Option<usize>,
    ) -> GossipSeenOutcome {
        let Some(msg_type) = MessageType::from_u8(packet.packet_type) else {
            return GossipSeenOutcome::default();
        };
        let is_broadcast = is_broadcast_packet(&packet);
        let cap = seen_capacity_override
            .unwrap_or(self.config.seen_capacity)
            .max(1);
        let is_signed = packet.signature.as_ref().is_some_and(|s| !s.is_empty());

        match msg_type {
            MessageType::GroupMessage => {
                if !is_broadcast
                    || !is_fresh_broadcast_packet(&packet, wall_now_ms)
                    || packet.retained_payload_bytes() > GROUP_MESSAGE_MAX_BYTES
                {
                    return GossipSeenOutcome::default();
                }
                if group_message_is_silent_telemetry(&packet.payload) {
                    return GossipSeenOutcome::default();
                }
                let packet_id = compute_packet_id(&packet);
                self.group_messages.insert(StoredGossipPacket {
                    packet_id,
                    packet,
                    fragment_stream_id: None,
                });
                self.group_messages
                    .trim_by_count_and_bytes(GROUP_MESSAGE_CAPACITY, GROUP_MESSAGE_MAX_BYTES);
                GossipSeenOutcome {
                    accepted: true,
                    cache_invalidated: true,
                    archive_dirty: false,
                    wake_maintenance: true,
                }
            }
            MessageType::Message => {
                if !is_broadcast
                    || !is_fresh_broadcast_packet(&packet, wall_now_ms)
                    || packet.retained_payload_bytes() > PUBLIC_MESSAGE_MAX_BYTES
                {
                    return GossipSeenOutcome::default();
                }
                let packet_id = compute_packet_id(&packet);
                let sender = PeerIdBytes::try_from(packet.sender_id.as_slice()).ok();
                self.messages.insert(StoredGossipPacket {
                    packet_id,
                    packet,
                    fragment_stream_id: None,
                });
                self.messages
                    .trim_by_count_and_bytes(cap, PUBLIC_MESSAGE_MAX_BYTES);
                if let Some(sender_id) = sender {
                    if let Some(live) = self.latest_announcements.get(&sender_id).cloned() {
                        self.record_historical_announcement(
                            sender_id,
                            live.packet_id,
                            live.packet,
                            cap,
                            mono_now_ms,
                        );
                    }
                }
                GossipSeenOutcome {
                    accepted: true,
                    cache_invalidated: true,
                    archive_dirty: is_signed,
                    wake_maintenance: true,
                }
            }
            MessageType::Fragment => {
                if !is_broadcast
                    || !is_fresh_broadcast_packet(&packet, wall_now_ms)
                    || packet.retained_payload_bytes() > FRAGMENT_MAX_BYTES
                {
                    return GossipSeenOutcome::default();
                }
                let Ok(frag) = FragmentPayload::decode(&packet.payload) else {
                    return GossipSeenOutcome::default();
                };
                if !is_gossip_syncable_type(frag.original_type) {
                    return GossipSeenOutcome::default();
                }
                let packet_id = compute_packet_id(&packet);
                self.fragments.insert(StoredGossipPacket {
                    packet_id,
                    packet,
                    fragment_stream_id: Some(frag.fragment_id),
                });
                self.fragments
                    .trim_by_count_and_bytes(FRAGMENT_CAPACITY, FRAGMENT_MAX_BYTES);
                GossipSeenOutcome {
                    accepted: true,
                    cache_invalidated: true,
                    archive_dirty: false,
                    wake_maintenance: true,
                }
            }
            MessageType::FileTransfer => {
                if !is_broadcast
                    || !is_fresh_broadcast_packet(&packet, wall_now_ms)
                    || packet.retained_payload_bytes() > FILE_TRANSFER_MAX_BYTES
                {
                    return GossipSeenOutcome::default();
                }
                let packet_id = compute_packet_id(&packet);
                self.file_transfers.insert(StoredGossipPacket {
                    packet_id,
                    packet,
                    fragment_stream_id: None,
                });
                self.file_transfers
                    .trim_by_count_and_bytes(FILE_TRANSFER_CAPACITY, FILE_TRANSFER_MAX_BYTES);
                GossipSeenOutcome {
                    accepted: true,
                    cache_invalidated: true,
                    archive_dirty: false,
                    wake_maintenance: true,
                }
            }
            MessageType::Announce => {
                if packet.timestamp > i64::MAX as u64 {
                    return GossipSeenOutcome::default();
                }
                if packet.timestamp > wall_now_ms.saturating_add(ANNOUNCE_MAX_CLOCK_SKEW_MS) {
                    return GossipSeenOutcome::default();
                }
                let Ok(sender) = PeerIdBytes::try_from(packet.sender_id.as_slice()) else {
                    return GossipSeenOutcome::default();
                };
                let packet_id = compute_packet_id(&packet);
                let age = wall_now_ms.saturating_sub(packet.timestamp);

                if age <= self.config.max_announcement_age_ms {
                    if let Some(prev) = self.latest_announcements.get(&sender) {
                        if packet.timestamp < prev.packet.timestamp {
                            return GossipSeenOutcome::default();
                        }
                    }
                    self.latest_announcements.insert(
                        sender,
                        StoredGossipPacket {
                            packet_id,
                            packet: packet.clone(),
                            fragment_stream_id: None,
                        },
                    );
                    self.enforce_announcement_capacity(cap);
                    self.clear_unannounced_tracking_for_sender(sender);
                    let has_messages = self
                        .messages
                        .iter()
                        .any(|m| m.packet.sender_id.as_slice() == sender.as_slice());
                    let mut archive_dirty = false;
                    if has_messages {
                        self.record_historical_announcement(
                            sender,
                            packet_id,
                            packet,
                            cap,
                            mono_now_ms,
                        );
                        archive_dirty = is_signed;
                    }
                    GossipSeenOutcome {
                        accepted: true,
                        cache_invalidated: true,
                        archive_dirty,
                        wake_maintenance: true,
                    }
                } else if packet.ttl == 0 && age <= HISTORICAL_ANNOUNCE_MAX_AGE_MS {
                    let recorded = self.record_historical_announcement(
                        sender,
                        packet_id,
                        packet,
                        cap,
                        mono_now_ms,
                    );
                    self.clear_unannounced_tracking_for_sender(sender);
                    let has_messages = self
                        .messages
                        .iter()
                        .any(|m| m.packet.sender_id.as_slice() == sender.as_slice());
                    GossipSeenOutcome {
                        accepted: recorded,
                        cache_invalidated: false,
                        archive_dirty: recorded && is_signed && has_messages,
                        wake_maintenance: recorded,
                    }
                } else {
                    GossipSeenOutcome::default()
                }
            }
            MessageType::PrekeyBundle => {
                if !is_broadcast || !is_fresh_prekey_bundle(&packet, wall_now_ms) {
                    return GossipSeenOutcome::default();
                }
                self.prekey_bundles
                    .retain(|_, e| is_fresh_prekey_bundle(&e.packet, wall_now_ms));
                if !self.store_prekey_bundle(compute_packet_id(&packet), packet) {
                    return GossipSeenOutcome::default();
                }
                GossipSeenOutcome {
                    accepted: true,
                    cache_invalidated: true,
                    archive_dirty: false,
                    wake_maintenance: true,
                }
            }
            MessageType::BoardPost => {
                if !is_broadcast {
                    return GossipSeenOutcome::default();
                }
                let packet_id = compute_packet_id(&packet);
                self.board_posts.insert(StoredGossipPacket {
                    packet_id,
                    packet,
                    fragment_stream_id: None,
                });
                self.board_posts.trim_by_count(BOARD_POST_CAPACITY);
                GossipSeenOutcome {
                    accepted: true,
                    cache_invalidated: true,
                    archive_dirty: false,
                    wake_maintenance: true,
                }
            }
            _ => GossipSeenOutcome::default(),
        }
    }

    /// Build a dependency-closed, hole-free `REQUEST_SYNC` TLV payload matching Android
    /// `GossipSyncManager.buildGcsPayload(types)`:
    /// - Clamps future-dated `ANNOUNCE` sort timestamps to `now + 2m` so `+10m` announces
    ///   cannot starve legitimate `+2m` messages.
    /// - Bundles each admitted `MESSAGE`'s fresh sender `ANNOUNCE` ahead of the message so
    ///   every GCS prefix stays dependency-closed, breaking cleanly at the capacity boundary
    ///   (with a `limit == 1` fallback so non-empty caches never emit empty filters).
    /// - Emits `since_timestamp` iff not all fresh non-announce candidates fit.
    /// - If announces alone would fill the filter, limits them to half of it: a filter covering no
    ///   message has no `since_timestamp`, and the responder would resend its whole store.
    pub fn build_gcs_request_payload(
        &mut self,
        types: SyncTypeFlags,
        seen_capacity: usize,
        gcs_max_bytes: usize,
        gcs_target_fpr: f64,
        wall_now_ms: u64,
    ) -> Result<GossipSnapshotPayload, ProtocolError> {
        let configured_cap = seen_capacity.max(1);
        let media_types = SyncTypeFlags::FRAGMENT.union(SyncTypeFlags::FILE_TRANSFER);
        let cap = if types == media_types {
            configured_cap.max(FRAGMENT_CAPACITY + FILE_TRANSFER_CAPACITY)
        } else if types == SyncTypeFlags::PREKEY_BUNDLE {
            PREKEY_BUNDLE_CAPACITY
        } else if types == SyncTypeFlags::BOARD_POST {
            BOARD_POST_CAPACITY
        } else {
            configured_cap
        };

        let max_announcement_age_ms = self.config.max_announcement_age_ms;
        let mut earliest_expiry_wall_ms = i64::MAX as u64;
        let mut fresh_announcements: HashMap<PeerIdBytes, StoredGossipPacket> = HashMap::new();
        let mut candidates: Vec<StoredGossipPacket> = Vec::new();

        if types.contains_type(MessageType::Announce) {
            for (&peer, entry) in &self.latest_announcements {
                if entry.packet.timestamp > i64::MAX as u64 {
                    continue;
                }
                let age = wall_now_ms.saturating_sub(entry.packet.timestamp);
                if age <= max_announcement_age_ms {
                    fresh_announcements.insert(peer, entry.clone());
                    candidates.push(entry.clone());
                    let expires = entry
                        .packet
                        .timestamp
                        .saturating_add(max_announcement_age_ms)
                        .min(i64::MAX as u64);
                    if expires < earliest_expiry_wall_ms {
                        earliest_expiry_wall_ms = expires;
                    }
                }
            }
        }

        let mut messages_pruned = false;
        if types.contains_type(MessageType::Message) {
            if self
                .messages
                .retain(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms))
            {
                messages_pruned = true;
            }
            for entry in self.messages.iter() {
                candidates.push(entry.clone());
                if let Some(exp) = broadcast_packet_expires_at_ms(&entry.packet) {
                    earliest_expiry_wall_ms = earliest_expiry_wall_ms.min(exp);
                }
            }
        }
        if types.contains_type(MessageType::GroupMessage) {
            self.group_messages
                .retain(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms));
            for entry in self.group_messages.iter() {
                candidates.push(entry.clone());
                if let Some(exp) = broadcast_packet_expires_at_ms(&entry.packet) {
                    earliest_expiry_wall_ms = earliest_expiry_wall_ms.min(exp);
                }
            }
        }
        if types.contains_type(MessageType::Fragment) {
            self.fragments
                .retain(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms));
            for entry in self.fragments.iter() {
                candidates.push(entry.clone());
                if let Some(exp) = broadcast_packet_expires_at_ms(&entry.packet) {
                    earliest_expiry_wall_ms = earliest_expiry_wall_ms.min(exp);
                }
            }
        }
        if types.contains_type(MessageType::FileTransfer) {
            self.file_transfers
                .retain(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms));
            for entry in self.file_transfers.iter() {
                candidates.push(entry.clone());
                if let Some(exp) = broadcast_packet_expires_at_ms(&entry.packet) {
                    earliest_expiry_wall_ms = earliest_expiry_wall_ms.min(exp);
                }
            }
        }

        if types.contains_type(MessageType::BoardPost) {
            candidates.extend(self.board_posts.iter().cloned());
        }
        if types.contains_type(MessageType::PrekeyBundle) {
            self.prekey_bundles
                .retain(|_, e| is_fresh_prekey_bundle(&e.packet, wall_now_ms));
            for entry in self.prekey_bundles.values() {
                candidates.push(entry.clone());
                earliest_expiry_wall_ms = earliest_expiry_wall_ms.min(
                    entry
                        .packet
                        .timestamp
                        .saturating_add(PREKEY_BUNDLE_MAX_AGE_MS),
                );
            }
        }

        let max_future_timestamp = wall_now_ms
            .saturating_add(STANDARD_TIMESTAMP_SKEW_MS)
            .min(i64::MAX as u64);

        bitchat_wire::compact_sort_unstable_by(&mut candidates, |a, b| {
            let ts_a = if a.packet.packet_type == MessageType::Announce.as_u8() {
                a.packet.timestamp.min(max_future_timestamp)
            } else {
                a.packet.timestamp
            };
            let ts_b = if b.packet.packet_type == MessageType::Announce.as_u8() {
                b.packet.timestamp.min(max_future_timestamp)
            } else {
                b.packet.timestamp
            };
            let ann_rank_a = u8::from(a.packet.packet_type == MessageType::Announce.as_u8());
            let ann_rank_b = u8::from(b.packet.packet_type == MessageType::Announce.as_u8());
            ts_b.cmp(&ts_a)
                .then_with(|| ann_rank_a.cmp(&ann_rank_b))
                .then_with(|| a.packet_id.cmp(&b.packet_id))
        });

        let p = gcs_derive_p(gcs_target_fpr);
        let include_announces = types.contains_type(MessageType::Announce);
        let total_non_announce = candidates
            .iter()
            .filter(|e| e.packet.packet_type != MessageType::Announce.as_u8())
            .count();
        let mut max_bytes = gcs_max_bytes;
        let mut cap = cap;
        let mut limit_announces = false;

        let (params, encoded_count, since_timestamp) = loop {
            let limit = cap.min(gcs_estimate_max_elements(max_bytes, p)).max(1);

            let mut selected: Vec<StoredGossipPacket> =
                Vec::with_capacity(limit.min(candidates.len()));
            let mut selected_ids: HashSet<[u8; 16]> =
                HashSet::with_capacity(limit.min(candidates.len()));
            let mut announces_left = if limit_announces { limit / 2 } else { limit };

            for entry in &candidates {
                if selected_ids.contains(&entry.packet_id) {
                    continue;
                }
                if entry.packet.packet_type == MessageType::Announce.as_u8() {
                    if announces_left == 0 {
                        continue;
                    }
                    announces_left -= 1;
                }
                let dep_announce = if entry.packet.packet_type == MessageType::Message.as_u8()
                    && include_announces
                {
                    PeerIdBytes::try_from(entry.packet.sender_id.as_slice())
                        .ok()
                        .and_then(|sender| fresh_announcements.get(&sender))
                        .filter(|ann| !selected_ids.contains(&ann.packet_id))
                } else {
                    None
                };
                let required = if dep_announce.is_some() { 2 } else { 1 };
                if selected.len() + required > limit {
                    if selected.is_empty() && required > limit && limit >= 1 {
                        selected_ids.insert(entry.packet_id);
                        selected.push(entry.clone());
                    }
                    break;
                }
                if let Some(ann) = dep_announce {
                    selected_ids.insert(ann.packet_id);
                    selected.push(ann.clone());
                }
                selected_ids.insert(entry.packet_id);
                selected.push(entry.clone());
            }

            let id_refs: Vec<&[u8]> = selected.iter().map(|e| e.packet_id.as_slice()).collect();
            let params = gcs_build_filter(&id_refs, max_bytes, gcs_target_fpr);
            let encoded_count = params.included_count.min(selected.len());
            let included = &selected[..encoded_count];

            let mut included_non_announce_count = 0usize;
            let mut min_included_non_announce_ts: Option<u64> = None;
            for entry in included {
                if entry.packet.packet_type != MessageType::Announce.as_u8() {
                    included_non_announce_count += 1;
                    min_included_non_announce_ts = Some(match min_included_non_announce_ts {
                        Some(prev) => prev.min(entry.packet.timestamp),
                        None => entry.packet.timestamp,
                    });
                }
            }

            if included_non_announce_count == 0
                && total_non_announce > 0
                && limit > 1
                && !limit_announces
            {
                limit_announces = true;
                continue;
            }

            let since_timestamp = if included_non_announce_count < total_non_announce {
                min_included_non_announce_ts
            } else {
                None
            };

            // All fragments of one packet share a timestamp. If the filter ends inside such a stream,
            // `since_timestamp` cannot exclude the uncovered rest and the responder re-sends it every
            // round, so retry once with the largest filter receivers accept.
            let included_ids: HashSet<[u8; 16]> = included.iter().map(|e| e.packet_id).collect();
            let splits_fragment_stream = since_timestamp.is_some_and(|since| {
                candidates.iter().any(|e| {
                    e.fragment_stream_id.is_some()
                        && e.packet.timestamp >= since
                        && !included_ids.contains(&e.packet_id)
                })
            });
            if splits_fragment_stream && max_bytes < RequestSyncPacket::DEFAULT_MAX_ACCEPT_BYTES {
                max_bytes = RequestSyncPacket::DEFAULT_MAX_ACCEPT_BYTES;
                cap = cap.max(FRAGMENT_CAPACITY);
                continue;
            }
            break (params, encoded_count, since_timestamp);
        };

        let wire_types = (!types.is_empty()).then_some(types);
        let req = RequestSyncPacket {
            p: params.p,
            m: params.m.max(1),
            data: params.data,
            types: wire_types,
            since_timestamp,
            fragment_id_filter: None,
        };
        let encoded_payload = req.encode()?;

        Ok(GossipSnapshotPayload {
            encoded_payload,
            earliest_expiry_wall_ms,
            included_count: encoded_count,
            since_timestamp,
            messages_pruned,
        })
    }

    /// Build a link-local (`ttl = 0`) `REQUEST_SYNC` packet covering our cached gossip set,
    /// and automatically register the pending response window in `RequestSyncTracker`.
    pub fn build_sync_request(
        &mut self,
        target_peer_id: Option<PeerIdBytes>,
        types: Option<SyncTypeFlags>,
        fragment_id_filter: Option<&[[u8; 8]]>,
        now_ms: u64,
    ) -> Result<BitchatPacket, ProtocolError> {
        // Normalize empty fragment-ID filter (`Some(&[])` -> `None`) so we never build an
        // empty GCS filter while omitting TLV 0x06.
        let normalized_fids = fragment_id_filter.filter(|ids| !ids.is_empty());
        // Empty SyncTypeFlags(0) omits TLV 0x04 on the wire; match responder default (PUBLIC_MESSAGES).
        let wire_types = types.filter(|t| !t.is_empty());
        let effective_types = wire_types.unwrap_or(SyncTypeFlags::PUBLIC_MESSAGES);

        let all_candidates = self.select_sync_candidates(effective_types, normalized_fids, now_ms);
        let total_non_announce = all_candidates
            .iter()
            .filter(|e| e.packet.packet_type != MessageType::Announce.as_u8())
            .count();

        let mut max_bytes = self.config.gcs_max_bytes;
        let mut capacity = if effective_types == SyncTypeFlags::PREKEY_BUNDLE {
            PREKEY_BUNDLE_CAPACITY
        } else if effective_types == SyncTypeFlags::BOARD_POST {
            BOARD_POST_CAPACITY
        } else {
            self.config.seen_capacity
        };
        let mut limit_announces = false;
        let p = gcs_derive_p(self.config.gcs_target_fpr);

        let (params, since_timestamp) = loop {
            let gcs_cap = gcs_estimate_max_elements(max_bytes, p);
            let limit = capacity.min(gcs_cap).max(1);
            let mut announces_left = if limit_announces { limit / 2 } else { limit };
            let mut selected: Vec<&StoredGossipPacket> =
                Vec::with_capacity(limit.min(all_candidates.len()));
            for entry in &all_candidates {
                if selected.len() >= limit {
                    break;
                }
                if entry.packet.packet_type == MessageType::Announce.as_u8() {
                    if announces_left == 0 {
                        continue;
                    }
                    announces_left -= 1;
                }
                selected.push(entry);
            }
            let id_refs: Vec<&[u8]> = selected.iter().map(|c| c.packet_id.as_slice()).collect();
            let params = gcs_build_filter(&id_refs, max_bytes, self.config.gcs_target_fpr);
            let covered = params.included_count.min(selected.len());
            let included = &selected[..covered];

            let mut included_non_announce_count = 0usize;
            let mut min_included_non_announce_ts: Option<u64> = None;
            for entry in included {
                if entry.packet.packet_type != MessageType::Announce.as_u8() {
                    included_non_announce_count += 1;
                    min_included_non_announce_ts = Some(match min_included_non_announce_ts {
                        Some(prev) => prev.min(entry.packet.timestamp),
                        None => entry.packet.timestamp,
                    });
                }
            }

            if included_non_announce_count == 0
                && total_non_announce > 0
                && limit > 1
                && !limit_announces
            {
                limit_announces = true;
                continue;
            }

            let since_timestamp = if included_non_announce_count < total_non_announce {
                min_included_non_announce_ts
            } else {
                None
            };

            // All fragments of one packet share a timestamp. If the filter ends inside such a stream,
            // `since_timestamp` cannot exclude the uncovered rest and the responder re-sends it every
            // round, so widen the filter to the largest size receivers accept.
            let included_ids: HashSet<[u8; 16]> = included.iter().map(|e| e.packet_id).collect();
            let splits_fragment_stream = since_timestamp.is_some_and(|since| {
                all_candidates.iter().any(|e| {
                    e.fragment_stream_id.is_some()
                        && e.packet.timestamp >= since
                        && !included_ids.contains(&e.packet_id)
                })
            });
            if splits_fragment_stream && max_bytes < RequestSyncPacket::DEFAULT_MAX_ACCEPT_BYTES {
                max_bytes = RequestSyncPacket::DEFAULT_MAX_ACCEPT_BYTES;
                capacity = capacity.max(FRAGMENT_CAPACITY);
                continue;
            }
            break (params, since_timestamp);
        };

        let fid_str = normalized_fids.and_then(RequestSyncPacket::encode_fragment_id_filter);
        let req = RequestSyncPacket {
            p: params.p,
            m: params.m,
            data: params.data,
            types: wire_types,
            since_timestamp,
            fragment_id_filter: fid_str,
        };
        let payload = req.encode()?;

        match target_peer_id {
            Some(peer) => self.tracker.register_unicast_request(peer, now_ms),
            None => self.tracker.register_broadcast_request(now_ms),
        }

        Ok(BitchatPacket {
            version: 1,
            packet_type: MessageType::RequestSync.as_u8(),
            sender_id: self.local_peer_id.to_vec(),
            recipient_id: target_peer_id.map(|p| p.to_vec()),
            timestamp: now_ms,
            payload,
            signature: None,
            ttl: 0, // Link-local only
            route: None,
            is_rsr: false,
            wire_payload: None,
        })
    }

    /// Check whether `peer` has exhausted its per-window sync response quota (8 / 30 s)
    /// without consuming a slot.
    pub fn is_peer_rate_limited(&mut self, peer: PeerIdBytes, mono_now_ms: u64) -> bool {
        let Some(hist) = self.response_history.get_mut(&peer) else {
            return false;
        };
        while let Some(&ts) = hist.front() {
            if mono_now_ms.saturating_sub(ts) >= SYNC_RESPONSE_RATE_WINDOW_MS {
                hist.pop_front();
            } else {
                break;
            }
        }
        hist.len() >= SYNC_RESPONSE_MAX_PER_WINDOW
    }

    /// Attempt to consume one sync-response quota slot for `peer` at `mono_now_ms`.
    pub fn try_consume_peer_response_quota(&mut self, peer: PeerIdBytes, mono_now_ms: u64) -> bool {
        self.prune_response_history(mono_now_ms);
        let hist = self.response_history.entry(peer).or_default();
        if hist.len() >= SYNC_RESPONSE_MAX_PER_WINDOW {
            return false;
        }
        hist.push_back(mono_now_ms);
        true
    }

    /// Plan an ordered sync response matching Android `GossipSyncManager.drainSyncResponses`:
    /// - Enforces broadcast/group freshness and prunes expired packets.
    /// - Serves fresh announces (`since == None || ts >= since || sender has missing message`)
    ///   plus historical key-bearing announces for departed senders of missing messages.
    /// - Caps repeated unannounced-message sends (`MAX_UNANNOUNCED_MESSAGE_RETRIES = 2`).
    /// - Emits `[missing_announces (chronological), missing_non_announce (chronological)]`
    ///   with `ttl = 0` and `is_rsr = true`.
    pub fn plan_sync_response(
        &mut self,
        from_peer_id: PeerIdBytes,
        request: &RequestSyncPacket,
        wall_now_ms: u64,
        enforce_rate_limit: bool,
        mono_now_ms: u64,
    ) -> GossipResponsePlan {
        if enforce_rate_limit && !self.try_consume_peer_response_quota(from_peer_id, mono_now_ms) {
            return GossipResponsePlan {
                packets: Vec::new(),
                messages_pruned: false,
                other_pruned: false,
            };
        }

        let requested_types = request.types.unwrap_or(SyncTypeFlags::PUBLIC_MESSAGES);
        let include_announces = requested_types.contains_type(MessageType::Announce);
        let peer_set = gcs_decode_to_sorted_set(request.p, request.m, &request.data);
        let targeted_streams: Option<HashSet<[u8; 8]>> = request
            .fragment_id_filter
            .as_deref()
            .map(RequestSyncPacket::decode_fragment_id_filter)
            .filter(|v| !v.is_empty())
            .map(|v| v.into_iter().collect());

        let max_announce_future = wall_now_ms.saturating_add(ANNOUNCE_MAX_CLOCK_SKEW_MS);
        let mut fresh_announcements: HashMap<PeerIdBytes, StoredGossipPacket> = HashMap::new();
        if include_announces {
            for (&peer, entry) in &self.latest_announcements {
                if entry.packet.timestamp > i64::MAX as u64 {
                    continue;
                }
                if entry.packet.timestamp <= max_announce_future
                    && wall_now_ms.saturating_sub(entry.packet.timestamp)
                        <= self.config.max_announcement_age_ms
                {
                    fresh_announcements.insert(peer, entry.clone());
                }
            }
        }

        let mut messages_pruned = false;
        let mut other_pruned = false;
        let mut non_announce_candidates: Vec<StoredGossipPacket> = Vec::new();

        if requested_types.contains_type(MessageType::Message) {
            if self
                .messages
                .retain(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms))
            {
                messages_pruned = true;
            }
            non_announce_candidates.extend(self.messages.iter().cloned());
        }
        if requested_types.contains_type(MessageType::GroupMessage) {
            if self
                .group_messages
                .retain(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms))
            {
                other_pruned = true;
            }
            non_announce_candidates.extend(self.group_messages.iter().cloned());
        }
        if requested_types.contains_type(MessageType::Fragment) {
            if self
                .fragments
                .retain(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms))
            {
                other_pruned = true;
            }
            non_announce_candidates.extend(self.fragments.iter().cloned());
        }
        if requested_types.contains_type(MessageType::FileTransfer) {
            if self
                .file_transfers
                .retain(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms))
            {
                other_pruned = true;
            }
            non_announce_candidates.extend(self.file_transfers.iter().cloned());
        }
        if requested_types.contains_type(MessageType::BoardPost) {
            non_announce_candidates.extend(self.board_posts.iter().cloned());
        }
        if requested_types.contains_type(MessageType::PrekeyBundle) {
            let before = self.prekey_bundles.len();
            self.prekey_bundles
                .retain(|_, e| is_fresh_prekey_bundle(&e.packet, wall_now_ms));
            other_pruned |= self.prekey_bundles.len() != before;
            non_announce_candidates.extend(self.prekey_bundles.values().cloned());
        }
        // Never echo a requester's own packets back to it.
        non_announce_candidates.retain(|e| e.packet.sender_id != from_peer_id);

        let mut historical_announcements: HashMap<PeerIdBytes, StoredGossipPacket> = HashMap::new();
        if include_announces && requested_types.contains_type(MessageType::Message) {
            for (&peer, stored) in &self.historical_announcements {
                if stored.packet.timestamp > i64::MAX as u64 {
                    continue;
                }
                if stored.packet.timestamp <= max_announce_future
                    && wall_now_ms.saturating_sub(stored.packet.timestamp)
                        <= HISTORICAL_ANNOUNCE_MAX_AGE_MS
                {
                    historical_announcements.insert(
                        peer,
                        StoredGossipPacket {
                            packet_id: stored.packet_id,
                            packet: stored.packet.clone(),
                            fragment_stream_id: None,
                        },
                    );
                }
            }
        }

        let since = request.since_timestamp;
        let mut missing_non_announce: Vec<([u8; 16], BitchatPacket)> = Vec::new();
        let mut senders_with_missing_messages: HashSet<PeerIdBytes> = HashSet::new();

        for entry in non_announce_candidates {
            let Some(msg_type) = MessageType::from_u8(entry.packet.packet_type) else {
                continue;
            };
            match msg_type {
                MessageType::Fragment => {
                    if let Some(ref wanted_streams) = targeted_streams {
                        match entry.fragment_stream_id {
                            Some(fid) if wanted_streams.contains(&fid) => {}
                            _ => continue,
                        }
                    } else if let Some(cutoff) = since {
                        if entry.packet.timestamp < cutoff {
                            continue;
                        }
                    }
                }
                MessageType::PrekeyBundle => {}
                _ => {
                    if let Some(cutoff) = since {
                        if entry.packet.timestamp < cutoff {
                            continue;
                        }
                    }
                }
            }

            if gcs_contains_id(&peer_set, request.m, &entry.packet_id) {
                continue;
            }

            if msg_type == MessageType::Message {
                if let Ok(sender) = PeerIdBytes::try_from(entry.packet.sender_id.as_slice()) {
                    let has_sender_announce = fresh_announcements.contains_key(&sender)
                        || historical_announcements.contains_key(&sender);
                    if include_announces
                        && !has_sender_announce
                        && !self.try_consume_unannounced_message_send(
                            from_peer_id,
                            entry.packet_id,
                            sender,
                        )
                    {
                        continue;
                    }
                    senders_with_missing_messages.insert(sender);
                }
            }
            missing_non_announce.push((entry.packet_id, entry.packet));
        }

        let mut missing_announces: Vec<([u8; 16], BitchatPacket)> = Vec::new();
        if include_announces {
            for (&sender, entry) in &fresh_announcements {
                if sender == from_peer_id {
                    continue;
                }
                let within_window = since.is_none()
                    || entry.packet.timestamp >= since.unwrap()
                    || senders_with_missing_messages.contains(&sender);
                if !within_window {
                    continue;
                }
                if gcs_contains_id(&peer_set, request.m, &entry.packet_id) {
                    continue;
                }
                missing_announces.push((entry.packet_id, entry.packet.clone()));
            }
            for sender in &senders_with_missing_messages {
                if fresh_announcements.contains_key(sender) {
                    continue;
                }
                if let Some(hist) = historical_announcements.get(sender) {
                    if gcs_contains_id(&peer_set, request.m, &hist.packet_id) {
                        continue;
                    }
                    missing_announces.push((hist.packet_id, hist.packet.clone()));
                }
            }
        }

        fn cmp_packet_pair(
            (id_a, a): &([u8; 16], BitchatPacket),
            (id_b, b): &([u8; 16], BitchatPacket),
        ) -> std::cmp::Ordering {
            a.timestamp.cmp(&b.timestamp).then_with(|| id_a.cmp(id_b))
        }
        bitchat_wire::compact_sort_unstable_by(&mut missing_announces, cmp_packet_pair);
        bitchat_wire::compact_sort_unstable_by(&mut missing_non_announce, cmp_packet_pair);

        let mut packets = Vec::with_capacity(missing_announces.len() + missing_non_announce.len());
        for (_, mut pkt) in missing_announces.into_iter().chain(missing_non_announce) {
            pkt.ttl = 0;
            pkt.is_rsr = true;
            packets.push(pkt);
        }

        GossipResponsePlan {
            packets,
            messages_pruned,
            other_pruned,
        }
    }

    /// Handle an inbound `REQUEST_SYNC` from `from_peer_id`, returning the ordered list of
    /// missing gossip packets marked with `is_rsr = true` and `ttl = 0`.
    ///
    /// Enforces per-peer response rate limiting (8 responses / 30 s window) and preserves
    /// iOS semantics (legacy `types == None` defaults to `PUBLIC_MESSAGES`, fresh announces
    /// & prekey bundles exempt from `since_timestamp`).
    pub fn handle_sync_request(
        &mut self,
        from_peer_id: PeerIdBytes,
        request: &RequestSyncPacket,
        now_ms: u64,
    ) -> Vec<BitchatPacket> {
        if !self.check_and_record_response_rate(from_peer_id, now_ms) {
            return Vec::new();
        }

        let requested_types = request.types.unwrap_or(SyncTypeFlags::PUBLIC_MESSAGES);
        let max_future_ts = now_ms.saturating_add(STANDARD_TIMESTAMP_SKEW_MS);

        let peer_set = gcs_decode_to_sorted_set(request.p, request.m, &request.data);
        let targeted_streams: Option<HashSet<[u8; 8]>> = request
            .fragment_id_filter
            .as_deref()
            .map(RequestSyncPacket::decode_fragment_id_filter)
            .filter(|v| !v.is_empty())
            .map(|v| v.into_iter().collect());

        // Never serve expired packets, or echo a requester's own packets back to it.
        let mut missing: Vec<(&[u8; 16], &BitchatPacket)> = Vec::new();

        // 1. Fresh announcements (exempt from `since_timestamp` and `fragment_id_filter`:
        //    announces carry Ed25519 signing keys needed to verify all other packets).
        if requested_types.contains_type(MessageType::Announce) {
            for (&sender, entry) in &self.latest_announcements {
                if sender == from_peer_id || entry.packet.timestamp > max_future_ts {
                    continue;
                }
                if now_ms.saturating_sub(entry.packet.timestamp)
                    > self.config.max_announcement_age_ms
                {
                    continue;
                }
                if !gcs_contains_id(&peer_set, request.m, &entry.packet_id) {
                    missing.push((&entry.packet_id, &entry.packet));
                }
            }
        }

        // 2. Archived broadcast packets & fragments across all non-announce stores
        for entry in self.all_non_announce_packets() {
            let Some(msg_type) = MessageType::from_u8(entry.packet.packet_type) else {
                continue;
            };
            if !requested_types.contains_type(msg_type) {
                continue;
            }
            if entry.packet.timestamp > max_future_ts
                || entry.packet.sender_id == from_peer_id
                || !is_servable(&entry.packet, now_ms)
            {
                continue;
            }

            match msg_type {
                MessageType::Fragment => {
                    if let Some(ref wanted_streams) = targeted_streams {
                        match entry.fragment_stream_id {
                            Some(fid) if wanted_streams.contains(&fid) => {}
                            _ => continue,
                        }
                    } else if let Some(since) = request.since_timestamp {
                        if entry.packet.timestamp < since {
                            continue;
                        }
                    }
                }
                MessageType::PrekeyBundle => {}
                _ => {
                    if let Some(since) = request.since_timestamp {
                        if entry.packet.timestamp < since {
                            continue;
                        }
                    }
                }
            }

            if !gcs_contains_id(&peer_set, request.m, &entry.packet_id) {
                missing.push((&entry.packet_id, &entry.packet));
            }
        }

        // Serve announcements first, then chronological by timestamp, then packet ID.
        bitchat_wire::compact_sort_unstable_by(&mut missing, |(id_a, a), (id_b, b)| {
            let rank_a = u8::from(a.packet_type != MessageType::Announce.as_u8());
            let rank_b = u8::from(b.packet_type != MessageType::Announce.as_u8());
            rank_a
                .cmp(&rank_b)
                .then_with(|| a.timestamp.cmp(&b.timestamp))
                .then_with(|| id_a.cmp(id_b))
        });

        missing
            .into_iter()
            .map(|(_, pkt)| {
                let mut served = pkt.clone();
                served.ttl = 0;
                served.is_rsr = true;
                served
            })
            .collect()
    }

    /// Periodic maintenance sweep: demotes stale live announces to historical (if sender still has
    /// fresh 6h messages), expires old packets & orphaned historical announces, and trims rate history.
    pub fn prune_expired(
        &mut self,
        wall_now_ms: u64,
        mono_now_ms: u64,
        seen_capacity_override: Option<usize>,
    ) -> GossipPruneResult {
        let cap = seen_capacity_override
            .unwrap_or(self.config.seen_capacity)
            .max(1);

        let stale_peers: Vec<PeerIdBytes> = self
            .latest_announcements
            .iter()
            .filter_map(|(&peer, entry)| {
                let age = wall_now_ms.saturating_sub(entry.packet.timestamp);
                (age > self.config.max_announcement_age_ms).then_some(peer)
            })
            .collect();
        let stale_announcements_pruned = stale_peers.len();
        for peer in stale_peers {
            self.remove_announcement_for_peer(peer, wall_now_ms, mono_now_ms, Some(cap));
        }

        let messages_pruned = self
            .messages
            .retain(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms));

        let active_message_senders: HashSet<PeerIdBytes> = self
            .messages
            .iter()
            .filter_map(|e| PeerIdBytes::try_from(e.packet.sender_id.as_slice()).ok())
            .collect();

        self.historical_announcements.retain(|sender, stored| {
            let expired_by_age = stored.packet.timestamp > i64::MAX as u64
                || wall_now_ms.saturating_sub(stored.packet.timestamp)
                    > HISTORICAL_ANNOUNCE_MAX_AGE_MS;
            let orphaned = !active_message_senders.contains(sender)
                && mono_now_ms.saturating_sub(stored.recorded_at_mono_ms)
                    > HISTORICAL_ANNOUNCE_ORPHAN_GRACE_MS;
            !expired_by_age && !orphaned
        });

        let groups_pruned = self
            .group_messages
            .retain(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms));
        let frags_pruned = self
            .fragments
            .retain(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms));
        let files_pruned = self
            .file_transfers
            .retain(|e| is_fresh_broadcast_packet(&e.packet, wall_now_ms));

        let bundles_before = self.prekey_bundles.len();
        self.prekey_bundles
            .retain(|_, e| is_fresh_prekey_bundle(&e.packet, wall_now_ms));
        let bundles_pruned = self.prekey_bundles.len() != bundles_before;

        self.prune_response_history(mono_now_ms);

        GossipPruneResult {
            stale_announcements_pruned,
            messages_pruned,
            other_pruned: groups_pruned || frags_pruned || files_pruned || bundles_pruned,
        }
    }

    /// Removes only the live announcement for `peer`, preserving it as a historical key-bearing
    /// prerequisite while any fresh 6-hour message from `peer` remains cached.
    pub fn remove_announcement_for_peer(
        &mut self,
        peer: PeerIdBytes,
        wall_now_ms: u64,
        mono_now_ms: u64,
        seen_capacity_override: Option<usize>,
    ) -> bool {
        let Some(removed) = self.latest_announcements.remove(&peer) else {
            return false;
        };
        let has_fresh_messages = self.messages.iter().any(|e| {
            e.packet.sender_id.as_slice() == peer.as_slice()
                && is_fresh_broadcast_packet(&e.packet, wall_now_ms)
        });
        if has_fresh_messages {
            let cap = seen_capacity_override
                .unwrap_or(self.config.seen_capacity)
                .max(1);
            self.record_historical_announcement(
                peer,
                removed.packet_id,
                removed.packet,
                cap,
                mono_now_ms,
            );
        }
        true
    }

    /// Returns `true` when initial peer sync should be split into separate core (`Announce`/
    /// `Message`/`GroupMessage`/`PrekeyBundle`/`BoardPost`) and media (`Fragment`/`FileTransfer`)
    /// `REQUEST_SYNC` frames so media fragments cannot pull `since_timestamp` past older chat
    /// (matches iOS `GossipSyncManager.shouldSplitInitialSync`).
    pub fn should_split_initial_sync(
        &self,
        core_types: SyncTypeFlags,
        media_types: SyncTypeFlags,
        extra_board_count: usize,
        now_ms: u64,
    ) -> bool {
        if media_types.is_empty() {
            return false;
        }
        let mut media_count = 0usize;
        if media_types.contains_type(MessageType::Fragment) {
            media_count += self
                .fragments
                .values()
                .filter(|e| is_servable(&e.packet, now_ms))
                .count();
        }
        if media_types.contains_type(MessageType::FileTransfer) {
            media_count += self
                .file_transfers
                .values()
                .filter(|e| is_servable(&e.packet, now_ms))
                .count();
        }
        if media_count == 0 {
            return false;
        }
        let mut core_count = 0usize;
        if core_types.contains_type(MessageType::Announce) {
            core_count += self.latest_announcements.len();
        }
        if core_types.contains_type(MessageType::Message) {
            core_count += self
                .messages
                .values()
                .filter(|e| is_servable(&e.packet, now_ms))
                .count();
        }
        if core_types.contains_type(MessageType::GroupMessage) {
            core_count += self
                .group_messages
                .values()
                .filter(|e| is_servable(&e.packet, now_ms))
                .count();
        }
        if core_types.contains_type(MessageType::PrekeyBundle) {
            core_count += self
                .prekey_bundles
                .values()
                .filter(|e| is_servable(&e.packet, now_ms))
                .count();
        }
        if core_types.contains_type(MessageType::BoardPost) {
            core_count += self
                .board_posts
                .values()
                .filter(|e| is_servable(&e.packet, now_ms))
                .count()
                .saturating_add(extra_board_count);
        }
        let p = gcs_derive_p(self.config.gcs_target_fpr);
        let n_max = gcs_estimate_max_elements(self.config.gcs_max_bytes, p);
        let cap = self.config.seen_capacity.max(1);
        core_count.saturating_add(media_count) > n_max.min(cap)
    }

    /// Surgically evicts ONLY cached fragments matching `(sender_id, fragment_id)` (e.g., after a
    /// poisoned or unparseable broadcast fragment reassembly), without disturbing other senders
    /// sharing the same 64-bit `fragment_id`. Returns the number of evicted fragments.
    pub fn remove_fragments_for_key(
        &mut self,
        sender_id: PeerIdBytes,
        fragment_id: [u8; 8],
    ) -> usize {
        let before = self.fragments.len();
        self.fragments.retain(|e| {
            !(e.packet.sender_id.as_slice() == sender_id.as_slice()
                && e.fragment_stream_id == Some(fragment_id))
        });
        before.saturating_sub(self.fragments.len())
    }

    pub fn remove_group_messages_from(&mut self, peer: PeerIdBytes) -> bool {
        self.group_messages
            .retain(|e| e.packet.sender_id.as_slice() != peer.as_slice())
    }

    /// Drops cached announcements, historical announces, unannounced tracking, messages,
    /// fragments, and file transfers from a blocked peer.
    pub fn remove_public_messages_from(&mut self, peer: PeerIdBytes) -> bool {
        let r_live = self.latest_announcements.remove(&peer).is_some();
        let r_hist = self.historical_announcements.remove(&peer).is_some();
        self.clear_unannounced_tracking_for_sender(peer);
        let r_msgs = self
            .messages
            .retain(|e| e.packet.sender_id.as_slice() != peer.as_slice());
        let r_frags = self
            .fragments
            .retain(|e| e.packet.sender_id.as_slice() != peer.as_slice());
        let r_files = self
            .file_transfers
            .retain(|e| e.packet.sender_id.as_slice() != peer.as_slice());
        r_live || r_hist || r_msgs || r_frags || r_files
    }

    pub fn remove_all_public_messages(&mut self) -> bool {
        self.historical_announcements.clear();
        self.unannounced_serve_order.clear();
        self.unannounced_serve_counts.clear();
        self.messages.clear()
    }

    pub fn clear(&mut self) {
        self.latest_announcements.clear();
        self.historical_announcements.clear();
        self.messages.clear();
        self.group_messages.clear();
        self.fragments.clear();
        self.file_transfers.clear();
        self.board_posts.clear();
        self.prekey_bundles.clear();
        self.response_history.clear();
        self.unannounced_serve_order.clear();
        self.unannounced_serve_counts.clear();
    }

    /// Builds a snapshot of signed public messages and their latest signed announcements
    /// (preferring the newer of live vs historical) for durable local archiving.
    pub fn archive_snapshot(&self) -> GossipArchiveSnapshot {
        let signed_messages: Vec<BitchatPacket> = self
            .messages
            .iter()
            .filter(|e| e.packet.signature.as_ref().is_some_and(|s| !s.is_empty()))
            .map(|e| e.packet.clone())
            .collect();
        if signed_messages.is_empty() {
            return GossipArchiveSnapshot::default();
        }
        let mut seen_senders = HashSet::new();
        let mut ordered_senders = Vec::new();
        for msg in &signed_messages {
            if let Ok(sender) = PeerIdBytes::try_from(msg.sender_id.as_slice()) {
                if seen_senders.insert(sender) {
                    ordered_senders.push(sender);
                }
            }
        }
        let mut announcements = Vec::with_capacity(ordered_senders.len());
        for sender in ordered_senders {
            let live = self
                .latest_announcements
                .get(&sender)
                .map(|e| &e.packet)
                .filter(|p| p.signature.as_ref().is_some_and(|s| !s.is_empty()));
            let hist = self
                .historical_announcements
                .get(&sender)
                .map(|e| &e.packet)
                .filter(|p| p.signature.as_ref().is_some_and(|s| !s.is_empty()));
            let best = match (live, hist) {
                (Some(l), Some(h)) => {
                    if l.timestamp >= h.timestamp {
                        Some(l)
                    } else {
                        Some(h)
                    }
                }
                (Some(l), None) => Some(l),
                (None, Some(h)) => Some(h),
                (None, None) => None,
            };
            if let Some(pkt) = best {
                announcements.push(pkt.clone());
            }
        }
        GossipArchiveSnapshot {
            messages: signed_messages,
            announcements,
        }
    }

    /// Merges restored messages ahead of existing in-memory messages, trims to `seen_capacity`,
    /// and records historical announcements for retained senders.
    pub fn restore_archive_snapshot(
        &mut self,
        restored_messages: Vec<BitchatPacket>,
        restored_announcements: Vec<BitchatPacket>,
        seen_capacity: usize,
        mono_now_ms: u64,
    ) -> GossipRestoreResult {
        let cap = seen_capacity.max(1);
        let existing = self.messages.take_all_ordered();
        let existing_ids: HashSet<[u8; 16]> = existing.iter().map(|e| e.packet_id).collect();
        let mut added_count = 0usize;

        for packet in &restored_messages {
            if packet.retained_payload_bytes() > PUBLIC_MESSAGE_MAX_BYTES {
                continue;
            }
            let id = compute_packet_id(packet);
            if !existing_ids.contains(&id) {
                self.messages.insert(StoredGossipPacket {
                    packet_id: id,
                    packet: packet.clone(),
                    fragment_stream_id: None,
                });
                added_count += 1;
            }
        }
        for entry in existing {
            self.messages.insert(entry);
        }
        self.messages
            .trim_by_count_and_bytes(cap, PUBLIC_MESSAGE_MAX_BYTES);

        let retained_senders: HashSet<PeerIdBytes> = self
            .messages
            .iter()
            .filter_map(|e| PeerIdBytes::try_from(e.packet.sender_id.as_slice()).ok())
            .collect();
        let mut retained_announcements = Vec::new();
        for announce in restored_announcements {
            let Ok(sender) = PeerIdBytes::try_from(announce.sender_id.as_slice()) else {
                continue;
            };
            if !retained_senders.contains(&sender) {
                continue;
            }
            let id = compute_packet_id(&announce);
            self.record_historical_announcement(sender, id, announce.clone(), cap, mono_now_ms);
            retained_announcements.push(announce);
        }

        let retained_messages: Vec<BitchatPacket> = restored_messages
            .into_iter()
            .filter(|p| self.messages.contains_key(&compute_packet_id(p)))
            .collect();

        GossipRestoreResult {
            added_count,
            retained_messages,
            retained_announcements,
        }
    }

    pub fn messages_is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    fn all_non_announce_packets(&self) -> impl Iterator<Item = &StoredGossipPacket> {
        self.messages
            .iter()
            .chain(self.group_messages.iter())
            .chain(self.fragments.iter())
            .chain(self.file_transfers.iter())
            .chain(self.board_posts.iter())
            .chain(self.prekey_bundles.values())
    }

    fn record_historical_announcement(
        &mut self,
        sender: PeerIdBytes,
        packet_id: [u8; 16],
        packet: BitchatPacket,
        cap: usize,
        mono_now_ms: u64,
    ) -> bool {
        if let Some(existing) = self.historical_announcements.get(&sender) {
            if packet.timestamp < existing.packet.timestamp {
                return false;
            }
            if existing.packet_id == packet_id {
                return false;
            }
        }
        let referenced_senders: HashSet<PeerIdBytes> = self
            .messages
            .iter()
            .filter_map(|e| PeerIdBytes::try_from(e.packet.sender_id.as_slice()).ok())
            .collect();
        let is_referenced = referenced_senders.contains(&sender);
        let orphan_cap = MAX_ORPHAN_HISTORICAL_ANNOUNCEMENTS.min(cap);

        self.historical_announcements.insert(
            sender,
            StoredHistoricalAnnouncement {
                packet_id,
                packet,
                recorded_at_mono_ms: mono_now_ms,
            },
        );

        // Cap orphan (unreferenced) historical announces separately so an orphan TTL=0 flood can
        // never evict a departed sender who still has cached 6-hour messages.
        let mut orphan_count = self
            .historical_announcements
            .keys()
            .filter(|k| !referenced_senders.contains(*k))
            .count();
        while orphan_count > orphan_cap {
            let victim = self
                .historical_announcements
                .iter()
                .filter(|(k, _)| !referenced_senders.contains(*k))
                .min_by_key(|(k, v)| (v.recorded_at_mono_ms, v.packet.timestamp, **k))
                .map(|(&k, _)| k);
            let Some(victim_key) = victim else {
                break;
            };
            self.historical_announcements.remove(&victim_key);
            orphan_count -= 1;
        }

        // Cap referenced entries at `cap`, always evicting any remaining orphans before referenced senders.
        let mut referenced_count = self
            .historical_announcements
            .keys()
            .filter(|k| referenced_senders.contains(*k))
            .count();
        while referenced_count > cap {
            let victim = self
                .historical_announcements
                .iter()
                .filter(|(k, _)| !referenced_senders.contains(*k))
                .min_by_key(|(k, v)| (v.packet.timestamp, **k))
                .or_else(|| {
                    self.historical_announcements
                        .iter()
                        .min_by_key(|(k, v)| (v.packet.timestamp, **k))
                })
                .map(|(&k, _)| k);
            let Some(victim_key) = victim else {
                break;
            };
            self.historical_announcements.remove(&victim_key);
            if referenced_senders.contains(&victim_key) {
                referenced_count -= 1;
            }
        }

        is_referenced
            || self
                .historical_announcements
                .get(&sender)
                .is_some_and(|e| e.packet_id == packet_id)
    }

    fn try_consume_unannounced_message_send(
        &mut self,
        requester: PeerIdBytes,
        packet_id: [u8; 16],
        sender: PeerIdBytes,
    ) -> bool {
        let key = (requester, packet_id);
        let count = self
            .unannounced_serve_counts
            .get(&key)
            .map_or(0, |&(c, _)| c);
        if count >= MAX_UNANNOUNCED_MESSAGE_RETRIES {
            return false;
        }
        if count > 0 {
            self.unannounced_serve_order.retain(|k| k != &key);
        }
        self.unannounced_serve_counts
            .insert(key, (count + 1, sender));
        self.unannounced_serve_order.push_back(key);
        while self.unannounced_serve_counts.len() > MAX_UNANNOUNCED_TRACKING_ENTRIES {
            let Some(oldest) = self.unannounced_serve_order.pop_front() else {
                break;
            };
            self.unannounced_serve_counts.remove(&oldest);
        }
        true
    }

    fn clear_unannounced_tracking_for_sender(&mut self, sender: PeerIdBytes) {
        if self.unannounced_serve_counts.is_empty() {
            return;
        }
        let before = self.unannounced_serve_counts.len();
        self.unannounced_serve_counts
            .retain(|_, &mut (_, s)| s != sender);
        if self.unannounced_serve_counts.len() != before {
            self.unannounced_serve_order
                .retain(|k| self.unannounced_serve_counts.contains_key(k));
        }
    }

    fn select_sync_candidates(
        &self,
        types: SyncTypeFlags,
        fragment_id_filter: Option<&[[u8; 8]]>,
        now_ms: u64,
    ) -> Vec<&StoredGossipPacket> {
        let wanted_streams: Option<HashSet<[u8; 8]>> =
            fragment_id_filter.map(|ids| ids.iter().copied().collect());
        let max_future_ts = now_ms.saturating_add(STANDARD_TIMESTAMP_SKEW_MS);
        let mut all: Vec<&StoredGossipPacket> = Vec::new();

        if types.contains_type(MessageType::Announce) {
            for entry in self.latest_announcements.values() {
                if entry.packet.timestamp <= max_future_ts
                    && now_ms.saturating_sub(entry.packet.timestamp)
                        <= self.config.max_announcement_age_ms
                {
                    all.push(entry);
                }
            }
        }

        for entry in self.all_non_announce_packets() {
            let Some(mt) = MessageType::from_u8(entry.packet.packet_type) else {
                continue;
            };
            if !types.contains_type(mt) {
                continue;
            }
            if entry.packet.timestamp > max_future_ts || !is_servable(&entry.packet, now_ms) {
                continue;
            }
            if mt == MessageType::Fragment {
                if let Some(ref streams) = wanted_streams {
                    match entry.fragment_stream_id {
                        Some(fid) if streams.contains(&fid) => {}
                        _ => continue,
                    }
                }
            }
            all.push(entry);
        }

        // Stable ordering: newest first, tie-break by packet ID.
        // Do NOT truncate here; `build_sync_request` slices at `limit` while computing
        // `since_timestamp` against the untruncated total candidate count.
        bitchat_wire::compact_sort_unstable_by(&mut all, |a, b| {
            b.packet
                .timestamp
                .cmp(&a.packet.timestamp)
                .then_with(|| a.packet_id.cmp(&b.packet_id))
        });

        all
    }

    fn enforce_announcement_capacity(&mut self, seen_capacity: usize) {
        let cap = seen_capacity.max(1);
        if self.latest_announcements.len() <= cap {
            return;
        }
        let mut by_age: Vec<(PeerIdBytes, u64)> = self
            .latest_announcements
            .iter()
            .map(|(&peer, e)| (peer, e.packet.timestamp))
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut by_age, |a, b| {
            a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0))
        });
        let drop_count = self.latest_announcements.len() - cap;
        for (peer, _) in by_age.into_iter().take(drop_count) {
            self.latest_announcements.remove(&peer);
        }
    }

    fn prune_response_history(&mut self, now_ms: u64) {
        self.response_history.retain(|_, hist| {
            crate::pull_back_future_stamps(hist, now_ms);
            while let Some(&ts) = hist.front() {
                if now_ms.saturating_sub(ts) >= SYNC_RESPONSE_RATE_WINDOW_MS {
                    hist.pop_front();
                } else {
                    break;
                }
            }
            !hist.is_empty()
        });
    }

    fn check_and_record_response_rate(&mut self, peer: PeerIdBytes, now_ms: u64) -> bool {
        const SYNC_RESPONSE_MAX_TRACKED_PEERS: usize = 512;
        // Prune expired timestamps and pull back future stamps so clock setback never wedges sync.
        self.response_history.retain(|_, hist| {
            crate::pull_back_future_stamps(hist, now_ms);
            while let Some(&ts) = hist.front() {
                if now_ms.saturating_sub(ts) > SYNC_RESPONSE_RATE_WINDOW_MS {
                    hist.pop_front();
                } else {
                    break;
                }
            }
            !hist.is_empty()
        });

        if !self.response_history.contains_key(&peer)
            && self.response_history.len() >= SYNC_RESPONSE_MAX_TRACKED_PEERS
        {
            if let Some(oldest_peer) = self
                .response_history
                .iter()
                .min_by_key(|(k, hist)| (hist.back().copied().unwrap_or(0), *k))
                .map(|(k, _)| *k)
            {
                self.response_history.remove(&oldest_peer);
            }
        }

        let hist = self.response_history.entry(peer).or_default();
        if hist.len() >= SYNC_RESPONSE_MAX_PER_WINDOW {
            return false;
        }
        hist.push_back(now_ms);
        true
    }
}

// ---------------------------------------------------------------------------
// Fail-Closed Gossip Archive Restore Validator (3-Pass Verification Pipeline)
// ---------------------------------------------------------------------------

/// Known live or historical key-pin state for an existing peer during archive restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GossipArchivePeerKeys {
    /// 16-char lowercase hex short peer ID.
    pub peer_id_hex: String,
    pub noise_public_key: Option<Vec<u8>>,
    pub signing_public_key: Option<Vec<u8>>,
}

/// Authenticated Noise `0x21` peer-state signing key pinned for a Noise static public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GossipArchiveAuthenticatedKey {
    pub noise_public_key: Vec<u8>,
    pub signing_public_key: Vec<u8>,
}

/// All inputs required for side-effect-free, fail-closed gossip archive validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GossipArchiveRestoreInput {
    /// Local 16-char hex peer ID (never filtered by blocklists).
    pub my_peer_id_hex: String,
    /// Local Ed25519 signing public key (used to verify own archived messages).
    pub local_signing_public_key: Option<Vec<u8>>,
    /// Restored candidate public broadcast `MESSAGE` packets.
    pub messages: Vec<BitchatPacket>,
    /// Restored candidate historical/live `ANNOUNCE` packets.
    pub announcements: Vec<BitchatPacket>,
    /// Blocked full 64-hex Noise key fingerprints (case-insensitive).
    pub blocked_fingerprints: Vec<String>,
    /// Live peers currently known in `PeerManager` (takes precedence over `historical_peers`).
    pub live_peers: Vec<GossipArchivePeerKeys>,
    /// Historical peers previously recorded in `PeerManager`.
    pub historical_peers: Vec<GossipArchivePeerKeys>,
    /// Noise `0x21` authenticated signing keys keyed by 32-byte Noise public key.
    pub authenticated_signing_keys: Vec<GossipArchiveAuthenticatedKey>,
    /// Current wall-clock time in milliseconds.
    pub now_ms: u64,
}

/// One verified announcement retained strictly because its sender authored >= 1 valid message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredPeerAnnouncement {
    pub sender_id_hex: String,
    pub packet: BitchatPacket,
    pub announcement: AnnouncementPacket,
    /// `true` iff `announcement.signing_public_key` matched a persisted Noise `0x21`
    /// authenticated signing key (authorizing `force_replace` over TOFU keys).
    pub matches_authenticated_signing_key: bool,
}

/// Output of [`validate_restored_gossip_archive`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GossipArchiveRestorePlan {
    pub valid_messages: Vec<BitchatPacket>,
    pub valid_announcements: Vec<RestoredPeerAnnouncement>,
}

fn sender_id_to_lower_hex(sender_id: &[u8]) -> Option<String> {
    if sender_id.len() != 8 {
        return None;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for &b in sender_id {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    Some(out)
}

/// Fail-closed 3-pass validator for restoring a persisted 6-hour public gossip archive.
///
/// Matches Android `GossipArchiveRestoreCoordinator.validateRestoredArchive` and iOS parity rules:
/// - **Empty fast path:** if `input.messages` is empty, returns empty immediately.
/// - **Blocklist:** lowercases `blocked_fingerprints` and extracts 16-hex peer prefixes;
///   `my_peer_id_hex` is NEVER blocked.
/// - **Pass 1 (Announcements):** enforces `MessageType::Announce`, prefix blocklist,
///   `preflight_announcement_identity(..., allow_historical = true)` (+10m future / 6h+3m past),
///   64-byte Ed25519 signature over `preflight.signing_preimages`, full fingerprint blocklist,
///   Noise `0x21` `authenticated_signing_keys` supremacy over TOFU, and live/historical peer key-pin
///   conflict checks; keeps newest per sender (`>=`).
/// - **Pass 2 (Messages):** enforces `MessageType::Message`, broadcast recipient, freshness
///   (+2m future / 6h past), `payload.len() <= max_payload_bytes(Message)` (128 KiB), 64-byte
///   signature, prefix blocklist, fail-closed signing key precedence (`self -> local_signing_public_key`,
///   else `verified announce -> live peer -> historical peer -> reject`), and Ed25519 verification
///   over `packet.signing_preimages_for_verification()`.
/// - **Pass 3 (Dependency Closure):** emits ONLY verified announcements whose sender authored at
///   least one valid message in Pass 2.
pub fn validate_restored_gossip_archive<F>(
    input: &GossipArchiveRestoreInput,
    verify_ed25519: F,
) -> GossipArchiveRestorePlan
where
    F: FnMut(&[u8], &[u8], &[u8]) -> bool,
{
    validate_restored_gossip_archive_with_watermark(input, None, verify_ed25519)
}

/// Fail-closed 3-pass gossip archive validator with optional iOS `clearedThrough` watermark
/// (`packet.timestamp > cleared_through_ms`) so messages cleared via `/clear` never resurface.
pub fn validate_restored_gossip_archive_with_watermark<F>(
    input: &GossipArchiveRestoreInput,
    cleared_through_ms: Option<u64>,
    mut verify_ed25519: F,
) -> GossipArchiveRestorePlan
where
    F: FnMut(&[u8], &[u8], &[u8]) -> bool,
{
    if input.messages.is_empty() {
        return GossipArchiveRestorePlan::default();
    }

    let my_peer_key = input.my_peer_id_hex.to_ascii_lowercase();
    let blocked_fingerprints: HashSet<String> = input
        .blocked_fingerprints
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let blocked_peer_prefixes: HashSet<String> = blocked_fingerprints
        .iter()
        .filter_map(|fp| fp.get(..16).map(str::to_owned))
        .collect();

    let mut live_by_peer: HashMap<String, &GossipArchivePeerKeys> =
        HashMap::with_capacity(input.live_peers.len());
    for peer in &input.live_peers {
        live_by_peer.insert(peer.peer_id_hex.to_ascii_lowercase(), peer);
    }
    let mut historical_by_peer: HashMap<String, &GossipArchivePeerKeys> =
        HashMap::with_capacity(input.historical_peers.len());
    for peer in &input.historical_peers {
        historical_by_peer.insert(peer.peer_id_hex.to_ascii_lowercase(), peer);
    }
    let mut auth_by_noise: HashMap<&[u8], &[u8]> =
        HashMap::with_capacity(input.authenticated_signing_keys.len());
    for entry in &input.authenticated_signing_keys {
        auth_by_noise.insert(
            entry.noise_public_key.as_slice(),
            entry.signing_public_key.as_slice(),
        );
    }

    // Pass 1: Verify announcements (preserving first-seen sender order for deterministic output).
    let mut verified_announces: HashMap<String, RestoredPeerAnnouncement> = HashMap::new();
    let mut sender_order: Vec<String> = Vec::new();
    for packet in &input.announcements {
        let Some(sender) = sender_id_to_lower_hex(&packet.sender_id) else {
            continue;
        };
        if sender != my_peer_key && blocked_peer_prefixes.contains(&sender) {
            continue;
        }
        let Some(signature) = packet.signature.as_deref() else {
            continue;
        };
        if signature.len() != SIGNATURE_SIZE {
            continue;
        }
        let Some(preflight) = preflight_announcement_identity(packet, &sender, input.now_ms, true)
        else {
            continue;
        };
        let verified_sig = preflight.signing_preimages.iter().any(|preimage| {
            verify_ed25519(
                signature,
                preimage,
                &preflight.announcement.signing_public_key,
            )
        });
        if !verified_sig {
            continue;
        }
        let fingerprint = public_key_fingerprint_hex(&preflight.announcement.noise_public_key);
        if sender != my_peer_key && blocked_fingerprints.contains(&fingerprint) {
            continue;
        }

        let persisted_signing_key = auth_by_noise
            .get(preflight.announcement.noise_public_key.as_slice())
            .copied();
        if let Some(pinned) = persisted_signing_key {
            if pinned != preflight.announcement.signing_public_key.as_slice() {
                continue;
            }
        }
        let matches_authenticated_signing_key = persisted_signing_key
            .is_some_and(|pinned| pinned == preflight.announcement.signing_public_key.as_slice());

        let existing_peer = live_by_peer
            .get(&sender)
            .or_else(|| historical_by_peer.get(&sender))
            .copied();
        if let Some(existing) = existing_peer {
            if let Some(existing_noise) = existing.noise_public_key.as_deref() {
                if existing_noise != preflight.announcement.noise_public_key.as_slice() {
                    continue;
                }
            }
            if !matches_authenticated_signing_key {
                if let Some(existing_signing) = existing.signing_public_key.as_deref() {
                    if existing_signing != preflight.announcement.signing_public_key.as_slice() {
                        continue;
                    }
                }
            }
        }

        let replace = verified_announces
            .get(&sender)
            .is_none_or(|prev| packet.timestamp >= prev.packet.timestamp);
        if replace {
            if !verified_announces.contains_key(&sender) {
                sender_order.push(sender.clone());
            }
            verified_announces.insert(
                sender.clone(),
                RestoredPeerAnnouncement {
                    sender_id_hex: sender,
                    packet: packet.clone(),
                    announcement: preflight.announcement,
                    matches_authenticated_signing_key,
                },
            );
        }
    }

    // Pass 2: Verify public broadcast MESSAGE packets fail-closed.
    let max_msg_payload = max_payload_bytes(MessageType::Message.as_u8());
    let mut valid_messages: Vec<BitchatPacket> = Vec::with_capacity(input.messages.len());
    let mut valid_senders: HashSet<String> = HashSet::new();

    for packet in &input.messages {
        if packet.packet_type != MessageType::Message.as_u8() {
            continue;
        }
        if !is_broadcast_packet(packet) || !is_fresh_broadcast_packet(packet, input.now_ms) {
            continue;
        }
        if let Some(watermark) = cleared_through_ms {
            if packet.timestamp <= watermark {
                continue;
            }
        }
        if packet.payload.len() > max_msg_payload {
            continue;
        }
        let Some(signature) = packet.signature.as_deref() else {
            continue;
        };
        if signature.len() != SIGNATURE_SIZE {
            continue;
        }
        let Some(sender) = sender_id_to_lower_hex(&packet.sender_id) else {
            continue;
        };
        if sender != my_peer_key && blocked_peer_prefixes.contains(&sender) {
            continue;
        }

        let signing_key: Option<&[u8]> = if sender == my_peer_key {
            input.local_signing_public_key.as_deref()
        } else {
            verified_announces
                .get(&sender)
                .map(|a| a.announcement.signing_public_key.as_slice())
                .or_else(|| {
                    live_by_peer
                        .get(&sender)
                        .or_else(|| historical_by_peer.get(&sender))
                        .and_then(|p| {
                            p.noise_public_key
                                .as_deref()
                                .and_then(|nk| auth_by_noise.get(nk).copied())
                                .or(p.signing_public_key.as_deref())
                        })
                })
        };
        let Some(signing_key) = signing_key else {
            continue;
        };
        let Ok(preimages) = packet.signing_preimages_for_verification() else {
            continue;
        };
        if preimages.is_empty()
            || !preimages
                .iter()
                .any(|preimage| verify_ed25519(signature, preimage, signing_key))
        {
            continue;
        }

        valid_messages.push(packet.clone());
        valid_senders.insert(sender);
    }

    // Pass 3: Retain ONLY verified announcements whose sender authored >= 1 valid message.
    let mut valid_announcements = Vec::new();
    for sender in sender_order {
        if valid_senders.contains(&sender) {
            if let Some(entry) = verified_announces.remove(&sender) {
                valid_announcements.push(entry);
            }
        }
    }

    GossipArchiveRestorePlan {
        valid_messages,
        valid_announcements,
    }
}

#[cfg(test)]
mod archive_restore_tests {
    use super::*;
    use bitchat_wire::{short_peer_id_bytes, short_peer_id_hex};

    fn mock_sig(key: &[u8]) -> Vec<u8> {
        let mut sig = vec![0u8; 64];
        sig[..32].copy_from_slice(&key[..32]);
        sig
    }

    fn mock_verify(sig: &[u8], _data: &[u8], pubkey: &[u8]) -> bool {
        sig.len() == 64 && pubkey.len() == 32 && &sig[..32] == pubkey
    }

    fn make_announce(noise: [u8; 32], signing: [u8; 32], ts: u64) -> BitchatPacket {
        let ann = AnnouncementPacket {
            nickname: "peer".into(),
            noise_public_key: noise.to_vec(),
            signing_public_key: signing.to_vec(),
            direct_neighbors: None,
            capabilities: None,
            bridge_geohash: None,
            unknown_tlvs: Vec::new(),
        };
        BitchatPacket {
            version: 1,
            packet_type: MessageType::Announce.as_u8(),
            sender_id: short_peer_id_bytes(&noise).to_vec(),
            recipient_id: None,
            timestamp: ts,
            payload: ann.encode().unwrap(),
            signature: Some(mock_sig(&signing)),
            ttl: 3,
            route: None,
            is_rsr: false,
            wire_payload: None,
        }
    }

    fn make_msg(sender_noise: [u8; 32], signing: [u8; 32], ts: u64, body: &[u8]) -> BitchatPacket {
        BitchatPacket {
            version: 1,
            packet_type: MessageType::Message.as_u8(),
            sender_id: short_peer_id_bytes(&sender_noise).to_vec(),
            recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
            timestamp: ts,
            payload: body.to_vec(),
            signature: Some(mock_sig(&signing)),
            ttl: 3,
            route: None,
            is_rsr: false,
            wire_payload: None,
        }
    }

    #[test]
    fn archive_validator_enforces_noise_auth_supremacy_blocklist_and_sender_closure() {
        let now = 1_700_000_000_000u64;
        let my_noise = [0x01u8; 32];
        let my_signing = [0x02u8; 32];
        let alice_noise = [0x11u8; 32];
        let alice_old_signing = [0x12u8; 32];
        let alice_auth_signing = [0x13u8; 32];
        let bob_noise = [0x21u8; 32];
        let bob_signing = [0x22u8; 32];
        let orphan_noise = [0x31u8; 32];
        let orphan_signing = [0x32u8; 32];

        let input = GossipArchiveRestoreInput {
            my_peer_id_hex: short_peer_id_hex(&my_noise),
            local_signing_public_key: Some(my_signing.to_vec()),
            messages: vec![
                // Own message (never blocked even if fingerprint listed).
                make_msg(my_noise, my_signing, now - 1_000, b"mine"),
                // Alice message signed by Noise 0x21 authenticated key (overrides old TOFU).
                make_msg(alice_noise, alice_auth_signing, now - 2_000, b"from-alice"),
                // Bob is blocked -> must be rejected.
                make_msg(bob_noise, bob_signing, now - 3_000, b"blocked"),
                // Expired > 6h -> rejected.
                make_msg(
                    alice_noise,
                    alice_auth_signing,
                    now - PUBLIC_MESSAGE_MAX_AGE_MS - 1,
                    b"stale",
                ),
            ],
            announcements: vec![
                make_announce(alice_noise, alice_auth_signing, now - 5_000),
                make_announce(bob_noise, bob_signing, now - 5_000),
                // Valid announce with zero messages -> stripped in Pass 3.
                make_announce(orphan_noise, orphan_signing, now - 5_000),
            ],
            blocked_fingerprints: vec![
                public_key_fingerprint_hex(&bob_noise),
                public_key_fingerprint_hex(&my_noise), // self must never be blocked
            ],
            live_peers: vec![GossipArchivePeerKeys {
                peer_id_hex: short_peer_id_hex(&alice_noise),
                noise_public_key: Some(alice_noise.to_vec()),
                signing_public_key: Some(alice_old_signing.to_vec()),
            }],
            historical_peers: Vec::new(),
            authenticated_signing_keys: vec![GossipArchiveAuthenticatedKey {
                noise_public_key: alice_noise.to_vec(),
                signing_public_key: alice_auth_signing.to_vec(),
            }],
            now_ms: now,
        };

        let plan = validate_restored_gossip_archive(&input, mock_verify);
        assert_eq!(plan.valid_messages.len(), 2);
        assert_eq!(plan.valid_messages[0].payload, b"mine");
        assert_eq!(plan.valid_messages[1].payload, b"from-alice");
        assert_eq!(plan.valid_announcements.len(), 1);
        assert_eq!(
            plan.valid_announcements[0].sender_id_hex,
            short_peer_id_hex(&alice_noise)
        );
        assert!(plan.valid_announcements[0].matches_authenticated_signing_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitchat_wire::WirePayloadEncoding;

    #[test]
    fn expiring_compressed_packets_releases_all_their_bytes() {
        let mut store = OrderedPacketStore::default();
        for i in 0..4u8 {
            store.insert(StoredGossipPacket {
                packet_id: [i; 16],
                packet: BitchatPacket {
                    version: 1,
                    packet_type: 2,
                    sender_id: vec![1; 8],
                    recipient_id: None,
                    timestamp: 1,
                    payload: vec![0; 100],
                    signature: None,
                    ttl: 1,
                    route: None,
                    is_rsr: false,
                    wire_payload: (i % 2 == 0)
                        .then(|| WirePayloadEncoding::Compressed(vec![0; 30])),
                },
                fragment_stream_id: None,
            });
        }
        assert_eq!(store.total_payload_bytes, 460);
        assert!(store.retain(|e| e.packet_id[0] >= 2));
        assert_eq!(store.total_payload_bytes, 230);
        assert!(store.retain(|_| false));
        assert_eq!(store.total_payload_bytes, 0);
    }
}
