use std::collections::{HashMap, HashSet, VecDeque};

use bitchat_wire::{
    compute_packet_id, gcs_build_filter, gcs_contains_id, gcs_decode_to_sorted_set, gcs_derive_p,
    gcs_estimate_max_elements, BitchatPacket, FragmentPayload, MessageType, RequestSyncPacket,
    SyncTypeFlags, BROADCAST_RECIPIENT_ID,
};

use crate::error::ProtocolError;
use crate::graph::PeerIdBytes;
use crate::relay::STANDARD_TIMESTAMP_SKEW_MS;

/// Sliding activity timeout for a pending unicast `REQUEST_SYNC` response window (30 s).
pub const RSR_ACTIVITY_WINDOW_MS: u64 = 30_000;
/// Hard maximum lifetime for a unicast sync response window (300 s, supports multi-fragment sync).
pub const RSR_MAX_RESPONSE_LIFETIME_MS: u64 = 300_000;
/// Fixed window for discovery broadcast `REQUEST_SYNC` responses (30 s).
pub const RSR_BROADCAST_WINDOW_MS: u64 = 30_000;
/// Per-peer sync response rate limit: max 8 responses per 30 s (`REQUEST_SYNC_MANAGER.md`).
pub const SYNC_RESPONSE_MAX_PER_WINDOW: usize = 8;
pub const SYNC_RESPONSE_RATE_WINDOW_MS: u64 = 30_000;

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
            now_ms.saturating_sub(req.last_activity_ms) <= RSR_ACTIVITY_WINDOW_MS
                && now_ms.saturating_sub(req.requested_at_ms) <= RSR_MAX_RESPONSE_LIFETIME_MS
        });
        if let Some(ts) = self.last_broadcast_ms {
            if now_ms.saturating_sub(ts) > RSR_BROADCAST_WINDOW_MS {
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
                let is_directed = packet
                    .recipient_id
                    .as_deref()
                    .is_some_and(|r| r != BROADCAST_RECIPIENT_ID.as_slice());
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
            if now_ms.saturating_sub(bcast_ts) <= RSR_BROADCAST_WINDOW_MS {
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
            max_announcement_age_ms: 180_000, // 3 minutes
        }
    }
}

struct StoredGossipPacket {
    packet_id: [u8; 16],
    packet: BitchatPacket,
    fragment_stream_id: Option<[u8; 8]>,
}

/// Sans-I/O gossip synchronization engine managing stored public packets, GCS filter
/// construction, `REQUEST_SYNC` handling (with rate limiting & targeted fragment resync),
/// and `RequestSyncTracker` attribution.
pub struct GossipSyncEngine {
    local_peer_id: PeerIdBytes,
    config: SyncConfig,
    latest_announcements: HashMap<PeerIdBytes, StoredGossipPacket>,
    packets: HashMap<[u8; 16], StoredGossipPacket>,
    tracker: RequestSyncTracker,
    response_history: HashMap<PeerIdBytes, VecDeque<u64>>,
}

impl GossipSyncEngine {
    pub fn new(local_peer_id: PeerIdBytes, config: SyncConfig) -> Self {
        Self {
            local_peer_id,
            config,
            latest_announcements: HashMap::new(),
            packets: HashMap::new(),
            tracker: RequestSyncTracker::new(),
            response_history: HashMap::new(),
        }
    }

    pub fn tracker(&self) -> &RequestSyncTracker {
        &self.tracker
    }

    pub fn tracker_mut(&mut self) -> &mut RequestSyncTracker {
        &mut self.tracker
    }

    /// Archive an observed public/broadcast gossip packet (announcements replace older per-sender).
    pub fn on_public_packet_seen(&mut self, packet: BitchatPacket) -> bool {
        let Some(msg_type) = MessageType::from_u8(packet.packet_type) else {
            return false;
        };

        // Directed non-fragment packets are never gossip-archived
        let is_directed = packet
            .recipient_id
            .as_deref()
            .is_some_and(|r| r != BROADCAST_RECIPIENT_ID.as_slice());
        if is_directed {
            return false;
        }

        let packet_id = compute_packet_id(&packet);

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
            self.enforce_announcement_capacity();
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

        self.packets.insert(
            packet_id,
            StoredGossipPacket {
                packet_id,
                packet,
                fragment_stream_id,
            },
        );
        self.enforce_packet_capacity();
        true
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

        let gcs_cap = gcs_estimate_max_elements(
            self.config.gcs_max_bytes,
            gcs_derive_p(self.config.gcs_target_fpr),
        );
        let limit = self.config.seen_capacity.min(gcs_cap).max(1);
        let take_n = all_candidates.len().min(limit);
        let id_refs: Vec<&[u8]> = all_candidates[..take_n]
            .iter()
            .map(|c| c.packet_id.as_slice())
            .collect();

        let params = gcs_build_filter(
            &id_refs,
            self.config.gcs_max_bytes,
            self.config.gcs_target_fpr,
        );
        // Compare `included_count` against the UNTRUNCATED total candidate count so
        // `since_timestamp` is always emitted whenever stored candidates exceed `limit`
        // or the GCS byte budget (matching iOS `GossipSyncManager.swift:784`).
        let since_timestamp =
            if params.included_count > 0 && params.included_count < all_candidates.len() {
                Some(all_candidates[params.included_count - 1].packet.timestamp)
            } else {
                None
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

    /// Handle an inbound `REQUEST_SYNC` from `from_peer_id`, returning the ordered list of
    /// missing gossip packets marked with `is_rsr = true` and `ttl = 0`.
    ///
    /// Enforces per-peer response rate limiting (8 responses / 30 s window).
    pub fn handle_sync_request(
        &mut self,
        from_peer_id: PeerIdBytes,
        request: &RequestSyncPacket,
        now_ms: u64,
    ) -> Vec<BitchatPacket> {
        if !self.check_and_record_response_rate(from_peer_id, now_ms) {
            return Vec::new();
        }

        // Legacy peers omitting TLV 0x04 (`request.types == None`) default strictly to
        // `PUBLIC_MESSAGES` (`Announce | Message`), matching iOS `GossipSyncManager.swift:573`.
        let requested_types = request.types.unwrap_or(SyncTypeFlags::PUBLIC_MESSAGES);
        let max_future_ts = now_ms.saturating_add(STANDARD_TIMESTAMP_SKEW_MS);

        let peer_set = gcs_decode_to_sorted_set(request.p, request.m, &request.data);
        let targeted_streams: Option<HashSet<[u8; 8]>> = request
            .fragment_id_filter
            .as_deref()
            .map(RequestSyncPacket::decode_fragment_id_filter)
            .filter(|v| !v.is_empty())
            .map(|v| v.into_iter().collect());

        let mut missing: Vec<(&[u8; 16], &BitchatPacket)> = Vec::new();

        // 1. Fresh announcements (exempt from `since_timestamp` and `fragment_id_filter`:
        //    announces carry Ed25519 signing keys needed to verify all other packets).
        if requested_types.contains_type(MessageType::Announce) {
            for entry in self.latest_announcements.values() {
                if entry.packet.timestamp > max_future_ts {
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

        // 2. Archived broadcast packets & fragments
        for entry in self.packets.values() {
            let Some(msg_type) = MessageType::from_u8(entry.packet.packet_type) else {
                continue;
            };
            if !requested_types.contains_type(msg_type) {
                continue;
            }
            if entry.packet.timestamp > max_future_ts {
                continue;
            }

            match msg_type {
                MessageType::Fragment => {
                    // `fragment_id_filter` narrows ONLY the fragment branch and bypasses `since_timestamp`.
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
                // Prekey bundles are exempt from `since_timestamp` (matching iOS `GossipSyncManager.swift:644-653`).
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
        missing.sort_by(|(id_a, a), (id_b, b)| {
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

        for entry in self.packets.values() {
            let Some(mt) = MessageType::from_u8(entry.packet.packet_type) else {
                continue;
            };
            if !types.contains_type(mt) {
                continue;
            }
            if entry.packet.timestamp > max_future_ts {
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
        all.sort_by(|a, b| {
            b.packet
                .timestamp
                .cmp(&a.packet.timestamp)
                .then_with(|| a.packet_id.cmp(&b.packet_id))
        });

        all
    }

    fn enforce_announcement_capacity(&mut self) {
        let cap = self.config.seen_capacity.max(1);
        if self.latest_announcements.len() <= cap {
            return;
        }
        let mut by_age: Vec<(PeerIdBytes, u64)> = self
            .latest_announcements
            .iter()
            .map(|(&peer, e)| (peer, e.packet.timestamp))
            .collect();
        by_age.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        let drop_count = self.latest_announcements.len() - cap;
        for (peer, _) in by_age.into_iter().take(drop_count) {
            self.latest_announcements.remove(&peer);
        }
    }

    fn enforce_packet_capacity(&mut self) {
        let cap = self.config.seen_capacity.max(1);
        if self.packets.len() <= cap {
            return;
        }
        let mut by_age: Vec<([u8; 16], u64)> = self
            .packets
            .iter()
            .map(|(&id, e)| (id, e.packet.timestamp))
            .collect();
        by_age.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        let drop_count = self.packets.len() - cap;
        for (id, _) in by_age.into_iter().take(drop_count) {
            self.packets.remove(&id);
        }
    }

    fn check_and_record_response_rate(&mut self, peer: PeerIdBytes, now_ms: u64) -> bool {
        // Prune expired timestamps and drop empty queues so departed peers do not leak keys.
        self.response_history.retain(|_, hist| {
            while let Some(&ts) = hist.front() {
                if now_ms.saturating_sub(ts) > SYNC_RESPONSE_RATE_WINDOW_MS {
                    hist.pop_front();
                } else {
                    break;
                }
            }
            !hist.is_empty()
        });

        let hist = self.response_history.entry(peer).or_default();
        if hist.len() >= SYNC_RESPONSE_MAX_PER_WINDOW {
            return false;
        }
        hist.push_back(now_ms);
        true
    }
}
