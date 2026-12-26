use std::collections::{HashMap, HashSet, VecDeque};

use bitchat_wire::{compute_packet_id, BitchatPacket, MessageType, BROADCAST_RECIPIENT_ID};

use crate::graph::PeerIdBytes;

/// Standard ingress timestamp skew tolerance (±2 minutes per `REQUEST_SYNC_MANAGER.md`).
pub const STANDARD_TIMESTAMP_SKEW_MS: u64 = 120_000;
/// Default packet dedup cache capacity.
pub const DEFAULT_DEDUP_CAPACITY: usize = 2_048;
/// Default packet dedup TTL (5 minutes).
pub const DEFAULT_DEDUP_TTL_MS: u64 = 300_000;
/// Maximum incoming/default mesh relay TTL (`TransportConfig.messageTTLDefault = 7`).
pub const MAX_RELAY_TTL: u8 = 7;
/// Connected-peer degree threshold for dense-graph TTL clamping (`TransportConfig.bleHighDegreeThreshold = 6`).
pub const HIGH_DEGREE_THRESHOLD: usize = 6;
/// Pre-decrement TTL cap for broadcast fragments & voice frames in dense graphs (`TransportConfig.bleFragmentRelayTtlCapDense = 5`).
pub const FRAGMENT_RELAY_TTL_CAP_DENSE: u8 = 5;

/// Bounded, time-expiring packet deduplication cache keyed by 16-byte deterministic packet ID.
pub struct PacketDeduplicator {
    capacity: usize,
    ttl_ms: u64,
    next_seq: u64,
    seen: HashMap<[u8; 16], (u64, u64)>,
    order: VecDeque<([u8; 16], u64, u64)>,
}

impl Default for PacketDeduplicator {
    fn default() -> Self {
        Self::new(DEFAULT_DEDUP_CAPACITY, DEFAULT_DEDUP_TTL_MS)
    }
}

impl PacketDeduplicator {
    pub fn new(capacity: usize, ttl_ms: u64) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_ms,
            next_seq: 0,
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Record `packet_id` at `now_ms`. Returns `true` if fresh (not seen within TTL),
    /// or `false` if this packet is a duplicate.
    pub fn check_and_insert(&mut self, packet_id: [u8; 16], now_ms: u64) -> bool {
        self.prune_expired(now_ms);
        if let Some(&(seen_at, _)) = self.seen.get(&packet_id) {
            if now_ms.saturating_sub(seen_at) < self.ttl_ms {
                return false;
            }
            // Remove expired non-head entry before capacity enforcement so re-inserting
            // this key does not needlessly evict an unrelated live entry.
            self.seen.remove(&packet_id);
        }
        while self.seen.len() >= self.capacity {
            if let Some((old_id, old_ts, old_seq)) = self.order.pop_front() {
                if self.seen.get(&old_id) == Some(&(old_ts, old_seq)) {
                    self.seen.remove(&old_id);
                }
            } else {
                break;
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.seen.insert(packet_id, (now_ms, seq));
        self.order.push_back((packet_id, now_ms, seq));
        if self.order.len() > self.capacity.saturating_mul(2) {
            let ttl_ms = self.ttl_ms;
            self.seen
                .retain(|_, &mut (ts, _)| now_ms.saturating_sub(ts) < ttl_ms);
            let seen = &self.seen;
            self.order
                .retain(|&(id, ts, s)| seen.get(&id) == Some(&(ts, s)));
        }
        true
    }

    pub fn contains(&self, packet_id: &[u8; 16], now_ms: u64) -> bool {
        self.seen
            .get(packet_id)
            .is_some_and(|&(ts, _)| now_ms.saturating_sub(ts) < self.ttl_ms)
    }

    pub fn prune_expired(&mut self, now_ms: u64) {
        while let Some(&(id, ts, seq)) = self.order.front() {
            if now_ms.saturating_sub(ts) >= self.ttl_ms {
                self.order.pop_front();
                if self.seen.get(&id) == Some(&(ts, seq)) {
                    self.seen.remove(&id);
                }
            } else {
                break;
            }
        }
    }

    pub fn clear(&mut self) {
        self.seen.clear();
        self.order.clear();
        self.next_seq = 0;
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Outcome of evaluating whether an inbound packet should be relayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayDecision {
    /// Do not relay (addressed to us, our own echo, TTL 0, link-local, duplicate, loop, or prob drop).
    Drop(DropReason),
    /// Unicast forward along explicit v2 source route; if `next_hop` is unreachable,
    /// fall back to flooding `packet` if `fallback_flood` is true.
    ForwardUnicast {
        next_hop: PeerIdBytes,
        packet: BitchatPacket,
        fallback_flood: bool,
    },
    /// Flood-broadcast the decremented packet to connected neighbors.
    Flood { packet: BitchatPacket },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    AddressedToSelf,
    OwnPacket,
    TtlExpired,
    LinkLocalType,
    UnknownType,
    DuplicatePacket,
    RouteLoopDetected,
    RelayDisabled,
    ProbabilisticThrottle,
}

/// Validate standard (non-RSR) packet timestamp within ±2 minutes of `now_ms`.
pub fn is_timestamp_within_standard_skew(packet_timestamp_ms: u64, now_ms: u64) -> bool {
    packet_timestamp_ms.abs_diff(now_ms) <= STANDARD_TIMESTAMP_SKEW_MS
}

/// Check whether `packet` is specifically addressed to `local_peer_id` (excluding broadcast).
pub fn is_addressed_to_peer(packet: &BitchatPacket, local_peer_id: PeerIdBytes) -> bool {
    let Some(recipient) = packet.recipient_id.as_deref() else {
        return false;
    };
    if recipient == BROADCAST_RECIPIENT_ID.as_slice() {
        return false;
    }
    recipient == local_peer_id.as_slice()
}

/// Legacy adaptive relay probability curve retained for API/FFI compatibility.
///
/// Note: `RelayEngine::evaluate_relay` uses deterministic degree-based TTL clamping
/// (`compute_relay_ttl`) matching iOS `RelayController.decide` (`7f70a62b`) and does
/// not probabilistically drop packets.
pub fn adaptive_relay_probability(decremented_ttl: u8, network_size: usize) -> f64 {
    if decremented_ttl >= 4 || network_size <= 10 {
        1.0
    } else if network_size <= 30 {
        0.85
    } else if network_size <= 50 {
        0.70
    } else if network_size <= 100 {
        0.55
    } else {
        0.40
    }
}

/// Deterministic relay TTL policy matching iOS `RelayController.decide` (`7f70a62b`).
///
/// - Link-local types (`RequestSync`, `AnnounceV2`) return `None`.
/// - Incoming TTL is capped to `MAX_RELAY_TTL` (`7`); packets with `ttl <= 1` return `None`
///   (`ttl == 1` is the final hop; `ttl == 0` is reserved for link-local / RSR frames).
/// - Session-critical and directed traffic (`NoiseHandshake`, directed `Fragment`, and
///   directed `NoiseEncrypted | CourierEnvelope | Ping | Pong | NostrCarrier`) always relay
///   with `ttl_cap - 1` (no dense-graph clamp).
/// - Broadcast `Fragment` and `VoiceFrame` clamp to `FRAGMENT_RELAY_TTL_CAP_DENSE` (`5`) when
///   `network_size >= HIGH_DEGREE_THRESHOLD` (`6`), yielding `next_ttl <= 4`.
/// - Other broadcasts clamp by degree (`>= 6 -> min(ttl_cap, 5) - 1`, `<= 2 -> ttl_cap - 1`,
///   `3..=5 -> min(ttl_cap, 7 if Announce else 6) - 1`).
pub fn compute_relay_ttl(
    msg_type: MessageType,
    incoming_ttl: u8,
    has_directed_recipient: bool,
    network_size: usize,
) -> Option<u8> {
    compute_relay_ttl_with_urgency(
        msg_type,
        incoming_ttl,
        has_directed_recipient,
        false,
        network_size,
    )
}

/// Deterministic relay TTL policy matching iOS `RelayController.decide`, including announce-class
/// headroom (`preferred = 7`) for urgent `BoardPost` notices.
pub fn compute_relay_ttl_with_urgency(
    msg_type: MessageType,
    incoming_ttl: u8,
    has_directed_recipient: bool,
    is_urgent_board_post: bool,
    network_size: usize,
) -> Option<u8> {
    if matches!(msg_type, MessageType::RequestSync | MessageType::AnnounceV2) {
        return None;
    }
    let ttl_cap = incoming_ttl.min(MAX_RELAY_TTL);
    if ttl_cap <= 1 {
        return None;
    }

    let is_handshake = msg_type == MessageType::NoiseHandshake;
    let is_directed_fragment = msg_type == MessageType::Fragment && has_directed_recipient;
    let is_directed_encrypted = has_directed_recipient
        && matches!(
            msg_type,
            MessageType::NoiseEncrypted
                | MessageType::CourierEnvelope
                | MessageType::Ping
                | MessageType::Pong
                | MessageType::NostrCarrier
        );
    if is_handshake || is_directed_fragment || is_directed_encrypted {
        return Some(ttl_cap - 1);
    }

    if matches!(msg_type, MessageType::Fragment | MessageType::VoiceFrame) {
        let cap = if network_size >= HIGH_DEGREE_THRESHOLD {
            FRAGMENT_RELAY_TTL_CAP_DENSE
        } else {
            MAX_RELAY_TTL
        };
        let ttl_limit = ttl_cap.min(cap);
        if ttl_limit <= 1 {
            return None;
        }
        return Some(ttl_limit - 1);
    }

    let ttl_limit = if network_size >= HIGH_DEGREE_THRESHOLD {
        ttl_cap.clamp(2, 5)
    } else if network_size <= 2 {
        ttl_cap
    } else {
        let preferred = if msg_type == MessageType::Announce
            || (msg_type == MessageType::BoardPost && is_urgent_board_post)
        {
            7
        } else {
            6
        };
        ttl_cap.clamp(2, preferred)
    };
    Some(ttl_limit - 1)
}

/// Pure Sans-I/O packet relay & deduplication engine.
pub struct RelayEngine {
    local_peer_id: PeerIdBytes,
    relay_enabled: bool,
    dedup: PacketDeduplicator,
}

impl RelayEngine {
    pub fn new(local_peer_id: PeerIdBytes) -> Self {
        Self {
            local_peer_id,
            relay_enabled: true,
            dedup: PacketDeduplicator::default(),
        }
    }

    pub fn set_relay_enabled(&mut self, enabled: bool) {
        self.relay_enabled = enabled;
    }

    pub fn is_relay_enabled(&self) -> bool {
        self.relay_enabled
    }

    pub fn deduplicator_mut(&mut self) -> &mut PacketDeduplicator {
        &mut self.dedup
    }

    /// Evaluate whether and how `packet` should be relayed at `now_ms`.
    ///
    /// Uses deterministic degree-based TTL clamping (`compute_relay_ttl`) matching iOS
    /// `RelayController.decide` (`7f70a62b`). `_random_unit` is retained for signature
    /// compatibility and is no longer used to drop packets.
    pub fn evaluate_relay(
        &mut self,
        packet: &BitchatPacket,
        network_size: usize,
        now_ms: u64,
        _random_unit: f64,
    ) -> RelayDecision {
        // 1. Addressed directly to us -> consume locally, never relay
        if is_addressed_to_peer(packet, self.local_peer_id) {
            return RelayDecision::Drop(DropReason::AddressedToSelf);
        }

        // 2. Authored by ourselves -> never echo back
        if packet.sender_id.as_slice() == self.local_peer_id.as_slice() {
            return RelayDecision::Drop(DropReason::OwnPacket);
        }

        // 3. Link-local or unknown message types are never relayed
        let Some(msg_type) = MessageType::from_u8(packet.packet_type) else {
            return RelayDecision::Drop(DropReason::UnknownType);
        };
        if packet.is_rsr || matches!(msg_type, MessageType::RequestSync | MessageType::AnnounceV2) {
            return RelayDecision::Drop(DropReason::LinkLocalType);
        }

        // 4. Relay disabled check BEFORE mutating dedup state
        if !self.relay_enabled {
            return RelayDecision::Drop(DropReason::RelayDisabled);
        }

        // 5. Cap incoming TTL to MAX_RELAY_TTL (7) and stop relaying at TTL <= 1
        //    (TTL == 1 is the final hop; TTL == 0 is reserved for link-local / RSR frames).
        let ttl_cap = packet.ttl.min(MAX_RELAY_TTL);
        if ttl_cap <= 1 {
            return RelayDecision::Drop(DropReason::TtlExpired);
        }

        // 6. Deduplication by deterministic 16-byte packet ID.
        //    Exclude Fragment (matching iOS BLEReceivePipeline `shouldDeduplicate`) so
        //    multi-fragment transfers & stalled-stream resyncs are not blocked for 5 minutes.
        if msg_type != MessageType::Fragment {
            let pkt_id = compute_packet_id(packet);
            if !self.dedup.check_and_insert(pkt_id, now_ms) {
                return RelayDecision::Drop(DropReason::DuplicatePacket);
            }
        }

        // 7. Source-route forwarding (v2+ with non-empty route)
        if packet.version >= 2 {
            if let Some(route) = &packet.route {
                if !route.is_empty() {
                    // Reject duplicate hops (routing loop protection)
                    let mut uniq: HashSet<&[u8]> = HashSet::with_capacity(route.len());
                    for hop in route {
                        if !uniq.insert(hop.as_slice()) {
                            return RelayDecision::Drop(DropReason::RouteLoopDetected);
                        }
                    }

                    if let Some(idx) = route
                        .iter()
                        .position(|hop| hop.as_slice() == self.local_peer_id.as_slice())
                    {
                        let next_hop_slice = if idx + 1 < route.len() {
                            Some(route[idx + 1].as_slice())
                        } else {
                            // Final hop must target a specific unicast peer, never broadcast.
                            packet
                                .recipient_id
                                .as_deref()
                                .filter(|r| *r != BROADCAST_RECIPIENT_ID.as_slice())
                        };
                        if let Some(nh) = next_hop_slice {
                            if let Ok(next_hop) = PeerIdBytes::try_from(nh) {
                                let mut relay_pkt = packet.clone();
                                relay_pkt.ttl = ttl_cap - 1;
                                return RelayDecision::ForwardUnicast {
                                    next_hop,
                                    packet: relay_pkt,
                                    fallback_flood: true,
                                };
                            }
                        }
                    }
                }
            }
        }

        // 8. Deterministic degree-based flood relay (preserving WirePayloadEncoding!)
        let has_directed_recipient = packet
            .recipient_id
            .as_deref()
            .is_some_and(|r| r != BROADCAST_RECIPIENT_ID.as_slice());
        let is_urgent_board_post = msg_type == MessageType::BoardPost
            && bitchat_wire::board_wire_urgent_flag(&packet.payload);
        let Some(next_ttl) = compute_relay_ttl_with_urgency(
            msg_type,
            packet.ttl,
            has_directed_recipient,
            is_urgent_board_post,
            network_size,
        ) else {
            return RelayDecision::Drop(DropReason::TtlExpired);
        };
        let mut relay_pkt = packet.clone();
        relay_pkt.ttl = next_ttl;
        RelayDecision::Flood { packet: relay_pkt }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_deduplicator_enforces_ttl_capacity_and_clear() {
        let mut dedup = PacketDeduplicator::new(2, 1_000);
        let id1 = [1u8; 16];
        let id2 = [2u8; 16];
        let id3 = [3u8; 16];

        assert!(dedup.check_and_insert(id1, 100));
        assert!(!dedup.check_and_insert(id1, 500));
        assert!(dedup.contains(&id1, 1_099));
        assert!(!dedup.contains(&id1, 1_100));

        assert!(dedup.check_and_insert(id2, 200));
        assert!(dedup.check_and_insert(id3, 300)); // evicts id1 by capacity=2
        assert_eq!(dedup.len(), 2);
        assert!(!dedup.contains(&id1, 300));
        assert!(dedup.contains(&id2, 300));
        assert!(dedup.contains(&id3, 300));

        dedup.clear();
        assert!(dedup.is_empty());
        assert!(dedup.check_and_insert(id2, 301));
    }

    #[test]
    fn relay_engine_never_relays_rsr_packets_even_with_high_ttl() {
        let local = [0xAAu8; 8];
        let sender = [0xBBu8; 8];
        let mut engine = RelayEngine::new(local);
        let rsr_packet = BitchatPacket {
            version: 1,
            packet_type: MessageType::Message.as_u8(),
            sender_id: sender.to_vec(),
            recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
            timestamp: 1_700_000_000_000,
            payload: b"rsr response".to_vec(),
            signature: None,
            ttl: 7,
            route: None,
            is_rsr: true,
            wire_payload: None,
        };
        assert_eq!(
            engine.evaluate_relay(&rsr_packet, 2, 1_700_000_000_000, 0.0),
            RelayDecision::Drop(DropReason::LinkLocalType)
        );
    }
}
