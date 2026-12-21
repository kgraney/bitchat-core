use std::collections::{HashMap, HashSet, VecDeque};

use bitchat_wire::{compute_packet_id, BitchatPacket, MessageType, BROADCAST_RECIPIENT_ID};

use crate::graph::PeerIdBytes;

/// Standard ingress timestamp skew tolerance (±2 minutes per `REQUEST_SYNC_MANAGER.md`).
pub const STANDARD_TIMESTAMP_SKEW_MS: u64 = 120_000;
/// Default packet dedup cache capacity.
pub const DEFAULT_DEDUP_CAPACITY: usize = 2_048;
/// Default packet dedup TTL (5 minutes).
pub const DEFAULT_DEDUP_TTL_MS: u64 = 300_000;

/// Bounded, time-expiring packet deduplication cache keyed by 16-byte deterministic packet ID.
pub struct PacketDeduplicator {
    capacity: usize,
    ttl_ms: u64,
    seen: HashMap<[u8; 16], u64>,
    order: VecDeque<([u8; 16], u64)>,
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
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Record `packet_id` at `now_ms`. Returns `true` if fresh (not seen within TTL),
    /// or `false` if this packet is a duplicate.
    pub fn check_and_insert(&mut self, packet_id: [u8; 16], now_ms: u64) -> bool {
        self.prune_expired(now_ms);
        if let Some(&seen_at) = self.seen.get(&packet_id) {
            if now_ms.saturating_sub(seen_at) < self.ttl_ms {
                return false;
            }
        }
        while self.seen.len() >= self.capacity {
            if let Some((old_id, old_ts)) = self.order.pop_front() {
                if self.seen.get(&old_id) == Some(&old_ts) {
                    self.seen.remove(&old_id);
                }
            } else {
                break;
            }
        }
        self.seen.insert(packet_id, now_ms);
        self.order.push_back((packet_id, now_ms));
        true
    }

    pub fn contains(&self, packet_id: &[u8; 16], now_ms: u64) -> bool {
        self.seen
            .get(packet_id)
            .is_some_and(|&ts| now_ms.saturating_sub(ts) < self.ttl_ms)
    }

    pub fn prune_expired(&mut self, now_ms: u64) {
        while let Some(&(id, ts)) = self.order.front() {
            if now_ms.saturating_sub(ts) >= self.ttl_ms {
                self.order.pop_front();
                if self.seen.get(&id) == Some(&ts) {
                    self.seen.remove(&id);
                }
            } else {
                break;
            }
        }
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

/// Adaptive relay probability curve matching Android & iOS mesh flood throttling.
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
    /// `random_unit` is a caller-supplied value in `[0.0, 1.0)` so adaptive flood
    /// throttling is 100% deterministic in tests.
    pub fn evaluate_relay(
        &mut self,
        packet: &BitchatPacket,
        network_size: usize,
        now_ms: u64,
        random_unit: f64,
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
        if matches!(
            msg_type,
            MessageType::RequestSync | MessageType::AnnounceV2
        ) {
            return RelayDecision::Drop(DropReason::LinkLocalType);
        }

        // 4. TTL check
        if packet.ttl == 0 {
            return RelayDecision::Drop(DropReason::TtlExpired);
        }

        // 5. Deduplication by deterministic 16-byte packet ID
        let pkt_id = compute_packet_id(packet);
        if !self.dedup.check_and_insert(pkt_id, now_ms) {
            return RelayDecision::Drop(DropReason::DuplicatePacket);
        }

        if !self.relay_enabled {
            return RelayDecision::Drop(DropReason::RelayDisabled);
        }

        // 6. Decrement TTL (preserving WirePayloadEncoding for signature integrity!)
        let mut next_ttl = packet.ttl - 1;
        if msg_type == MessageType::VoiceFrame && network_size > 6 {
            next_ttl = next_ttl.min(5);
        }
        let mut relay_pkt = packet.clone();
        relay_pkt.ttl = next_ttl;

        // 7. Source-route forwarding (v2+ with non-empty route)
        if relay_pkt.version >= 2 {
            if let Some(route) = &relay_pkt.route {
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
                            relay_pkt.recipient_id.as_deref()
                        };
                        if let Some(nh) = next_hop_slice {
                            if let Ok(next_hop) = PeerIdBytes::try_from(nh) {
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

        // 8. Adaptive flood decision
        let prob = adaptive_relay_probability(relay_pkt.ttl, network_size);
        if random_unit < prob {
            RelayDecision::Flood { packet: relay_pkt }
        } else {
            RelayDecision::Drop(DropReason::ProbabilisticThrottle)
        }
    }
}
