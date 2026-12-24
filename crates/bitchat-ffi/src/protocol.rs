use std::sync::Mutex;

use bitchat_protocol as protocol;
use bitchat_wire as wire;

use crate::{AnnouncementPacket, AuthenticatedPeerStatePacket, BitchatPacket, RequestSyncPacket};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ProtocolError {
    #[error("invalid peer ID length (expected 8 bytes)")]
    InvalidPeerId,
    #[error("wire encoding error: {reason}")]
    Wire { reason: String },
    #[error("message content exceeds all transport limits")]
    ContentTooLarge,
}

impl From<protocol::ProtocolError> for ProtocolError {
    fn from(err: protocol::ProtocolError) -> Self {
        match err {
            protocol::ProtocolError::InvalidPeerId => Self::InvalidPeerId,
            protocol::ProtocolError::Wire(e) => Self::Wire {
                reason: e.to_string(),
            },
            protocol::ProtocolError::ContentTooLarge => Self::ContentTooLarge,
        }
    }
}

fn to_peer_id(bytes: &[u8]) -> Result<protocol::PeerIdBytes, ProtocolError> {
    bytes.try_into().map_err(|_| ProtocolError::InvalidPeerId)
}

fn to_peer_id_list(list: &[Vec<u8>]) -> Result<Vec<protocol::PeerIdBytes>, ProtocolError> {
    list.iter().map(|b| to_peer_id(b)).collect()
}

fn sanitize_peer_id_list(list: &[Vec<u8>]) -> Vec<protocol::PeerIdBytes> {
    list.iter().filter_map(|b| to_peer_id(b).ok()).collect()
}

// ---------------------------------------------------------------------------
// Mesh Topology Graph & Source Routing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GraphNode {
    pub peer_id: Vec<u8>,
    pub nickname: Option<String>,
    pub v2_capable: bool,
}

impl From<protocol::GraphNode> for GraphNode {
    fn from(n: protocol::GraphNode) -> Self {
        Self {
            peer_id: n.peer_id.to_vec(),
            nickname: n.nickname,
            v2_capable: n.v2_capable,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GraphEdge {
    pub peer_a: Vec<u8>,
    pub peer_b: Vec<u8>,
    pub is_confirmed: bool,
    pub confirmed_by: Option<Vec<u8>>,
}

impl From<protocol::GraphEdge> for GraphEdge {
    fn from(e: protocol::GraphEdge) -> Self {
        Self {
            peer_a: e.a.to_vec(),
            peer_b: e.b.to_vec(),
            is_confirmed: e.is_confirmed,
            confirmed_by: e.confirmed_by.map(|p| p.to_vec()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GraphSnapshot {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

impl From<protocol::GraphSnapshot> for GraphSnapshot {
    fn from(s: protocol::GraphSnapshot) -> Self {
        Self {
            nodes: s.nodes.into_iter().map(Into::into).collect(),
            edges: s.edges.into_iter().map(Into::into).collect(),
        }
    }
}

/// Thread-safe Sans-I/O mesh topology graph exported via UniFFI.
#[derive(uniffi::Object)]
pub struct MeshTopologyGraph {
    inner: Mutex<protocol::MeshTopologyGraph>,
}

#[uniffi::export]
impl MeshTopologyGraph {
    #[uniffi::constructor]
    pub fn new(entry_ttl_ms: u64, failure_cooldown_ms: u64) -> Self {
        Self {
            inner: Mutex::new(protocol::MeshTopologyGraph::new(
                entry_ttl_ms,
                failure_cooldown_ms,
            )),
        }
    }

    #[uniffi::constructor]
    pub fn with_defaults() -> Self {
        Self {
            inner: Mutex::new(protocol::MeshTopologyGraph::default()),
        }
    }

    pub fn update_from_announcement(
        &self,
        origin: Vec<u8>,
        nickname: Option<String>,
        neighbors: Option<Vec<Vec<u8>>>,
        has_capabilities_tlv: bool,
        packet_timestamp_ms: u64,
        now_ms: u64,
    ) -> Result<bool, ProtocolError> {
        let origin_id = to_peer_id(&origin)?;
        // Sanitize each neighbor entry individually (matching iOS MeshTopologyTracker)
        // so one malformed entry does not reject the entire peer announcement.
        let neighbor_ids = neighbors.map(|list| sanitize_peer_id_list(&list));
        let mut guard = self.inner.lock().unwrap();
        Ok(guard.update_from_announcement(
            origin_id,
            nickname.as_deref(),
            neighbor_ids.as_deref(),
            has_capabilities_tlv,
            packet_timestamp_ms,
            now_ms,
        ))
    }

    pub fn update_local_neighbors(
        &self,
        local_peer_id: Vec<u8>,
        neighbors: Vec<Vec<u8>>,
        now_ms: u64,
    ) -> Result<bool, ProtocolError> {
        let local_id = to_peer_id(&local_peer_id)?;
        let neighbor_ids = sanitize_peer_id_list(&neighbors);
        Ok(self
            .inner
            .lock()
            .unwrap()
            .update_local_neighbors(local_id, &neighbor_ids, now_ms))
    }

    pub fn mark_v2_capable(&self, peer: Vec<u8>, now_ms: u64) -> Result<(), ProtocolError> {
        let peer_id = to_peer_id(&peer)?;
        self.inner.lock().unwrap().mark_v2_capable(peer_id, now_ms);
        Ok(())
    }

    pub fn is_v2_capable(&self, peer: Vec<u8>, now_ms: u64) -> Result<bool, ProtocolError> {
        let peer_id = to_peer_id(&peer)?;
        Ok(self.inner.lock().unwrap().is_v2_capable(peer_id, now_ms))
    }

    pub fn record_route_failure(
        &self,
        from_peer: Vec<u8>,
        to_peer: Vec<u8>,
        now_ms: u64,
    ) -> Result<(), ProtocolError> {
        let from_id = to_peer_id(&from_peer)?;
        let to_id = to_peer_id(&to_peer)?;
        self.inner
            .lock()
            .unwrap()
            .record_route_failure(from_id, to_id, now_ms);
        Ok(())
    }

    pub fn has_recent_route_failure(
        &self,
        from_peer: Vec<u8>,
        to_peer: Vec<u8>,
        now_ms: u64,
    ) -> Result<bool, ProtocolError> {
        let from_id = to_peer_id(&from_peer)?;
        let to_id = to_peer_id(&to_peer)?;
        Ok(self
            .inner
            .lock()
            .unwrap()
            .has_recent_route_failure(from_id, to_id, now_ms))
    }

    pub fn remove_peer(&self, peer: Vec<u8>) -> Result<(), ProtocolError> {
        let peer_id = to_peer_id(&peer)?;
        self.inner.lock().unwrap().remove_peer(peer_id);
        Ok(())
    }

    pub fn prune_expired(&self, now_ms: u64) {
        self.inner.lock().unwrap().prune_expired(now_ms);
    }

    pub fn has_confirmed_edge(
        &self,
        peer_a: Vec<u8>,
        peer_b: Vec<u8>,
        now_ms: u64,
    ) -> Result<bool, ProtocolError> {
        let a = to_peer_id(&peer_a)?;
        let b = to_peer_id(&peer_b)?;
        Ok(self.inner.lock().unwrap().has_confirmed_edge(a, b, now_ms))
    }

    pub fn snapshot(&self, now_ms: u64) -> GraphSnapshot {
        self.inner.lock().unwrap().snapshot(now_ms).into()
    }

    pub fn find_source_route(
        &self,
        from_peer: Vec<u8>,
        to_peer: Vec<u8>,
        max_intermediate_hops: u32,
        require_v2_capable: bool,
        now_ms: u64,
    ) -> Result<Option<Vec<Vec<u8>>>, ProtocolError> {
        let from_id = to_peer_id(&from_peer)?;
        let to_id = to_peer_id(&to_peer)?;
        Ok(self
            .inner
            .lock()
            .unwrap()
            .find_source_route(
                from_id,
                to_id,
                max_intermediate_hops as usize,
                require_v2_capable,
                now_ms,
            )
            .map(|hops| hops.into_iter().map(|h| h.to_vec()).collect()))
    }

    pub fn plan_source_route_for_packet(
        &self,
        packet: BitchatPacket,
        local_peer_id: Vec<u8>,
        directly_connected_peers: Vec<Vec<u8>>,
        now_ms: u64,
    ) -> Result<Option<Vec<Vec<u8>>>, ProtocolError> {
        let local_id = to_peer_id(&local_peer_id)?;
        let direct_ids = to_peer_id_list(&directly_connected_peers)?;
        let inner_pkt: wire::BitchatPacket = packet.into();
        Ok(self
            .inner
            .lock()
            .unwrap()
            .plan_source_route_for_packet(&inner_pkt, local_id, &direct_ids, now_ms)
            .map(|hops| hops.into_iter().map(|h| h.to_vec()).collect()))
    }
}

// ---------------------------------------------------------------------------
// Packet Relay & Deduplication Engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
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

impl From<protocol::DropReason> for DropReason {
    fn from(r: protocol::DropReason) -> Self {
        match r {
            protocol::DropReason::AddressedToSelf => Self::AddressedToSelf,
            protocol::DropReason::OwnPacket => Self::OwnPacket,
            protocol::DropReason::TtlExpired => Self::TtlExpired,
            protocol::DropReason::LinkLocalType => Self::LinkLocalType,
            protocol::DropReason::UnknownType => Self::UnknownType,
            protocol::DropReason::DuplicatePacket => Self::DuplicatePacket,
            protocol::DropReason::RouteLoopDetected => Self::RouteLoopDetected,
            protocol::DropReason::RelayDisabled => Self::RelayDisabled,
            protocol::DropReason::ProbabilisticThrottle => Self::ProbabilisticThrottle,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum RelayDecision {
    Drop {
        reason: DropReason,
    },
    ForwardUnicast {
        next_hop: Vec<u8>,
        packet: BitchatPacket,
        fallback_flood: bool,
    },
    Flood {
        packet: BitchatPacket,
    },
}

impl From<protocol::RelayDecision> for RelayDecision {
    fn from(d: protocol::RelayDecision) -> Self {
        match d {
            protocol::RelayDecision::Drop(reason) => Self::Drop {
                reason: reason.into(),
            },
            protocol::RelayDecision::ForwardUnicast {
                next_hop,
                packet,
                fallback_flood,
            } => Self::ForwardUnicast {
                next_hop: next_hop.to_vec(),
                packet: packet.into(),
                fallback_flood,
            },
            protocol::RelayDecision::Flood { packet } => Self::Flood {
                packet: packet.into(),
            },
        }
    }
}

/// Thread-safe bounded, time-expiring packet/handshake deduplication cache exported via UniFFI.
#[derive(uniffi::Object)]
pub struct PacketDeduplicator {
    inner: Mutex<protocol::PacketDeduplicator>,
}

fn key_bytes_to_dedup_id(key_bytes: &[u8]) -> [u8; 16] {
    let digest = bitchat_crypto::sha256(key_bytes);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

#[uniffi::export]
impl PacketDeduplicator {
    #[uniffi::constructor]
    pub fn new(capacity: u32, ttl_ms: u64) -> Self {
        Self {
            inner: Mutex::new(protocol::PacketDeduplicator::new(capacity as usize, ttl_ms)),
        }
    }

    #[uniffi::constructor]
    pub fn with_defaults() -> Self {
        Self {
            inner: Mutex::new(protocol::PacketDeduplicator::default()),
        }
    }

    /// Record a 16-byte packet ID at `now_ms`. Returns `true` if fresh (not seen within TTL).
    pub fn check_and_insert(&self, packet_id: Vec<u8>, now_ms: u64) -> Result<bool, ProtocolError> {
        let id: [u8; 16] = packet_id.try_into().map_err(|_| ProtocolError::Wire {
            reason: "packet_id must be 16 bytes".into(),
        })?;
        Ok(self.inner.lock().unwrap().check_and_insert(id, now_ms))
    }

    /// Check whether a 16-byte packet ID is currently live within TTL at `now_ms`.
    pub fn contains(&self, packet_id: Vec<u8>, now_ms: u64) -> Result<bool, ProtocolError> {
        let id: [u8; 16] = packet_id.try_into().map_err(|_| ProtocolError::Wire {
            reason: "packet_id must be 16 bytes".into(),
        })?;
        Ok(self.inner.lock().unwrap().contains(&id, now_ms))
    }

    /// Hash arbitrary key bytes with SHA-256 (128-bit key) and record at `now_ms`.
    /// Returns `true` if fresh (not seen within TTL), `false` if duplicate.
    pub fn check_and_insert_key(&self, key_bytes: Vec<u8>, now_ms: u64) -> bool {
        let id = key_bytes_to_dedup_id(&key_bytes);
        self.inner.lock().unwrap().check_and_insert(id, now_ms)
    }

    /// Check whether arbitrary key bytes are currently live within TTL at `now_ms`.
    pub fn contains_key(&self, key_bytes: Vec<u8>, now_ms: u64) -> bool {
        let id = key_bytes_to_dedup_id(&key_bytes);
        self.inner.lock().unwrap().contains(&id, now_ms)
    }

    pub fn prune_expired(&self, now_ms: u64) {
        self.inner.lock().unwrap().prune_expired(now_ms);
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }

    pub fn len(&self) -> u64 {
        self.inner.lock().unwrap().len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().is_empty()
    }
}

/// Thread-safe Sans-I/O packet relay and deduplication engine exported via UniFFI.
#[derive(uniffi::Object)]
pub struct RelayEngine {
    inner: Mutex<protocol::RelayEngine>,
}

#[uniffi::export]
impl RelayEngine {
    #[uniffi::constructor]
    pub fn new(local_peer_id: Vec<u8>) -> Result<Self, ProtocolError> {
        let local_id = to_peer_id(&local_peer_id)?;
        Ok(Self {
            inner: Mutex::new(protocol::RelayEngine::new(local_id)),
        })
    }

    pub fn set_relay_enabled(&self, enabled: bool) {
        self.inner.lock().unwrap().set_relay_enabled(enabled);
    }

    pub fn is_relay_enabled(&self) -> bool {
        self.inner.lock().unwrap().is_relay_enabled()
    }

    pub fn evaluate_relay(
        &self,
        packet: BitchatPacket,
        network_size: u32,
        now_ms: u64,
        random_unit: f64,
    ) -> RelayDecision {
        let inner_pkt: wire::BitchatPacket = packet.into();
        self.inner
            .lock()
            .unwrap()
            .evaluate_relay(&inner_pkt, network_size as usize, now_ms, random_unit)
            .into()
    }

    pub fn prune_dedup_expired(&self, now_ms: u64) {
        self.inner
            .lock()
            .unwrap()
            .deduplicator_mut()
            .prune_expired(now_ms);
    }

    pub fn dedup_len(&self) -> u64 {
        self.inner.lock().unwrap().deduplicator_mut().len() as u64
    }
}

// ---------------------------------------------------------------------------
// Gossip Sync & RequestSync / RSR Engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RsrValidation {
    Accepted,
    DisallowedType,
    FutureDated,
    Unsolicited,
}

impl From<protocol::RsrValidation> for RsrValidation {
    fn from(v: protocol::RsrValidation) -> Self {
        match v {
            protocol::RsrValidation::Accepted => Self::Accepted,
            protocol::RsrValidation::DisallowedType => Self::DisallowedType,
            protocol::RsrValidation::FutureDated => Self::FutureDated,
            protocol::RsrValidation::Unsolicited => Self::Unsolicited,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct SyncConfig {
    pub seen_capacity: u32,
    pub gcs_max_bytes: u32,
    pub gcs_target_fpr: f64,
    pub max_announcement_age_ms: u64,
}

impl From<SyncConfig> for protocol::SyncConfig {
    fn from(c: SyncConfig) -> Self {
        Self {
            seen_capacity: c.seen_capacity as usize,
            gcs_max_bytes: c.gcs_max_bytes as usize,
            gcs_target_fpr: c.gcs_target_fpr,
            max_announcement_age_ms: c.max_announcement_age_ms,
        }
    }
}

impl From<protocol::SyncConfig> for SyncConfig {
    fn from(c: protocol::SyncConfig) -> Self {
        Self {
            seen_capacity: c.seen_capacity as u32,
            gcs_max_bytes: c.gcs_max_bytes as u32,
            gcs_target_fpr: c.gcs_target_fpr,
            max_announcement_age_ms: c.max_announcement_age_ms,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct GossipSeenOutcome {
    pub accepted: bool,
    pub cache_invalidated: bool,
    pub archive_dirty: bool,
    pub wake_maintenance: bool,
}

impl From<protocol::GossipSeenOutcome> for GossipSeenOutcome {
    fn from(o: protocol::GossipSeenOutcome) -> Self {
        Self {
            accepted: o.accepted,
            cache_invalidated: o.cache_invalidated,
            archive_dirty: o.archive_dirty,
            wake_maintenance: o.wake_maintenance,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GossipSnapshotPayload {
    pub encoded_payload: Vec<u8>,
    pub earliest_expiry_wall_ms: u64,
    pub included_count: u64,
    pub since_timestamp: Option<u64>,
    pub messages_pruned: bool,
}

impl From<protocol::GossipSnapshotPayload> for GossipSnapshotPayload {
    fn from(s: protocol::GossipSnapshotPayload) -> Self {
        Self {
            encoded_payload: s.encoded_payload,
            earliest_expiry_wall_ms: s.earliest_expiry_wall_ms,
            included_count: s.included_count as u64,
            since_timestamp: s.since_timestamp,
            messages_pruned: s.messages_pruned,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GossipResponsePlan {
    pub packets: Vec<BitchatPacket>,
    pub messages_pruned: bool,
    pub other_pruned: bool,
}

impl From<protocol::GossipResponsePlan> for GossipResponsePlan {
    fn from(p: protocol::GossipResponsePlan) -> Self {
        Self {
            packets: p.packets.into_iter().map(Into::into).collect(),
            messages_pruned: p.messages_pruned,
            other_pruned: p.other_pruned,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct GossipPruneResult {
    pub stale_announcements_pruned: u64,
    pub messages_pruned: bool,
    pub other_pruned: bool,
}

impl From<protocol::GossipPruneResult> for GossipPruneResult {
    fn from(r: protocol::GossipPruneResult) -> Self {
        Self {
            stale_announcements_pruned: r.stale_announcements_pruned as u64,
            messages_pruned: r.messages_pruned,
            other_pruned: r.other_pruned,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GossipArchiveSnapshot {
    pub messages: Vec<BitchatPacket>,
    pub announcements: Vec<BitchatPacket>,
}

impl From<protocol::GossipArchiveSnapshot> for GossipArchiveSnapshot {
    fn from(s: protocol::GossipArchiveSnapshot) -> Self {
        Self {
            messages: s.messages.into_iter().map(Into::into).collect(),
            announcements: s.announcements.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GossipRestoreResult {
    pub added_count: u64,
    pub retained_messages: Vec<BitchatPacket>,
    pub retained_announcements: Vec<BitchatPacket>,
}

impl From<protocol::GossipRestoreResult> for GossipRestoreResult {
    fn from(r: protocol::GossipRestoreResult) -> Self {
        Self {
            added_count: r.added_count as u64,
            retained_messages: r.retained_messages.into_iter().map(Into::into).collect(),
            retained_announcements: r
                .retained_announcements
                .into_iter()
                .map(Into::into)
                .collect(),
        }
    }
}

/// Thread-safe Sans-I/O gossip sync & RSR validation engine exported via UniFFI.
#[derive(uniffi::Object)]
pub struct GossipSyncEngine {
    inner: Mutex<protocol::GossipSyncEngine>,
}

#[uniffi::export]
impl GossipSyncEngine {
    #[uniffi::constructor]
    pub fn new(local_peer_id: Vec<u8>, config: SyncConfig) -> Result<Self, ProtocolError> {
        let local_id = to_peer_id(&local_peer_id)?;
        Ok(Self {
            inner: Mutex::new(protocol::GossipSyncEngine::new(local_id, config.into())),
        })
    }

    #[uniffi::constructor]
    pub fn with_defaults(local_peer_id: Vec<u8>) -> Result<Self, ProtocolError> {
        let local_id = to_peer_id(&local_peer_id)?;
        Ok(Self {
            inner: Mutex::new(protocol::GossipSyncEngine::new(
                local_id,
                protocol::SyncConfig::default(),
            )),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().is_empty()
    }

    pub fn messages_is_empty(&self) -> bool {
        self.inner.lock().unwrap().messages_is_empty()
    }

    pub fn has_fresh_media_candidates(&self, wall_now_ms: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .has_fresh_media_candidates(wall_now_ms)
    }

    pub fn on_public_packet_seen(&self, packet: BitchatPacket) -> bool {
        self.inner
            .lock()
            .unwrap()
            .on_public_packet_seen(packet.into())
    }

    pub fn on_public_packet_seen_at(
        &self,
        packet: BitchatPacket,
        wall_now_ms: u64,
        mono_now_ms: u64,
        seen_capacity_override: Option<u32>,
    ) -> GossipSeenOutcome {
        self.inner
            .lock()
            .unwrap()
            .on_public_packet_seen_at(
                packet.into(),
                wall_now_ms,
                mono_now_ms,
                seen_capacity_override.map(|n| n as usize),
            )
            .into()
    }

    pub fn build_gcs_request_payload(
        &self,
        types_raw: u64,
        seen_capacity: u32,
        gcs_max_bytes: u32,
        gcs_target_fpr: f64,
        wall_now_ms: u64,
    ) -> Result<GossipSnapshotPayload, ProtocolError> {
        self.inner
            .lock()
            .unwrap()
            .build_gcs_request_payload(
                wire::SyncTypeFlags::from_raw(types_raw),
                seen_capacity as usize,
                gcs_max_bytes as usize,
                gcs_target_fpr,
                wall_now_ms,
            )
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn build_sync_request(
        &self,
        target_peer_id: Option<Vec<u8>>,
        types_raw: Option<u64>,
        fragment_id_filter: Option<Vec<Vec<u8>>>,
        now_ms: u64,
    ) -> Result<BitchatPacket, ProtocolError> {
        let target = match target_peer_id {
            Some(bytes) => Some(to_peer_id(&bytes)?),
            None => None,
        };
        // Silently skip non-8-byte fragment IDs and map empty filter to None
        // (matching `encode_fragment_id_filter` and iOS `RequestSyncPacket`).
        let fids: Option<Vec<[u8; 8]>> = fragment_id_filter
            .map(|list| sanitize_peer_id_list(&list))
            .filter(|v| !v.is_empty());
        let types = types_raw.map(wire::SyncTypeFlags::from_raw);
        self.inner
            .lock()
            .unwrap()
            .build_sync_request(target, types, fids.as_deref(), now_ms)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn is_peer_rate_limited(
        &self,
        peer_id: Vec<u8>,
        mono_now_ms: u64,
    ) -> Result<bool, ProtocolError> {
        let id = to_peer_id(&peer_id)?;
        Ok(self
            .inner
            .lock()
            .unwrap()
            .is_peer_rate_limited(id, mono_now_ms))
    }

    pub fn try_consume_peer_response_quota(
        &self,
        peer_id: Vec<u8>,
        mono_now_ms: u64,
    ) -> Result<bool, ProtocolError> {
        let id = to_peer_id(&peer_id)?;
        Ok(self
            .inner
            .lock()
            .unwrap()
            .try_consume_peer_response_quota(id, mono_now_ms))
    }

    pub fn plan_sync_response(
        &self,
        from_peer_id: Vec<u8>,
        request: RequestSyncPacket,
        wall_now_ms: u64,
        enforce_rate_limit: bool,
        mono_now_ms: u64,
    ) -> Result<GossipResponsePlan, ProtocolError> {
        let from_id = to_peer_id(&from_peer_id)?;
        let inner_req: wire::RequestSyncPacket = request.into();
        Ok(self
            .inner
            .lock()
            .unwrap()
            .plan_sync_response(
                from_id,
                &inner_req,
                wall_now_ms,
                enforce_rate_limit,
                mono_now_ms,
            )
            .into())
    }

    pub fn handle_sync_request(
        &self,
        from_peer_id: Vec<u8>,
        request: RequestSyncPacket,
        now_ms: u64,
    ) -> Result<Vec<BitchatPacket>, ProtocolError> {
        let from_id = to_peer_id(&from_peer_id)?;
        let inner_req: wire::RequestSyncPacket = request.into();
        Ok(self
            .inner
            .lock()
            .unwrap()
            .handle_sync_request(from_id, &inner_req, now_ms)
            .into_iter()
            .map(Into::into)
            .collect())
    }

    pub fn prune_expired(
        &self,
        wall_now_ms: u64,
        mono_now_ms: u64,
        seen_capacity_override: Option<u32>,
    ) -> GossipPruneResult {
        self.inner
            .lock()
            .unwrap()
            .prune_expired(
                wall_now_ms,
                mono_now_ms,
                seen_capacity_override.map(|n| n as usize),
            )
            .into()
    }

    pub fn remove_announcement_for_peer(
        &self,
        peer_id: Vec<u8>,
        wall_now_ms: u64,
        mono_now_ms: u64,
        seen_capacity_override: Option<u32>,
    ) -> Result<bool, ProtocolError> {
        let id = to_peer_id(&peer_id)?;
        Ok(self.inner.lock().unwrap().remove_announcement_for_peer(
            id,
            wall_now_ms,
            mono_now_ms,
            seen_capacity_override.map(|n| n as usize),
        ))
    }

    pub fn remove_group_messages_from(&self, peer_id: Vec<u8>) -> Result<bool, ProtocolError> {
        let id = to_peer_id(&peer_id)?;
        Ok(self.inner.lock().unwrap().remove_group_messages_from(id))
    }

    pub fn remove_public_messages_from(&self, peer_id: Vec<u8>) -> Result<bool, ProtocolError> {
        let id = to_peer_id(&peer_id)?;
        Ok(self.inner.lock().unwrap().remove_public_messages_from(id))
    }

    pub fn remove_all_public_messages(&self) -> bool {
        self.inner.lock().unwrap().remove_all_public_messages()
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }

    pub fn archive_snapshot(&self) -> GossipArchiveSnapshot {
        self.inner.lock().unwrap().archive_snapshot().into()
    }

    pub fn restore_archive_snapshot(
        &self,
        restored_messages: Vec<BitchatPacket>,
        restored_announcements: Vec<BitchatPacket>,
        seen_capacity: u32,
        mono_now_ms: u64,
    ) -> GossipRestoreResult {
        let msgs: Vec<wire::BitchatPacket> =
            restored_messages.into_iter().map(Into::into).collect();
        let anns: Vec<wire::BitchatPacket> =
            restored_announcements.into_iter().map(Into::into).collect();
        self.inner
            .lock()
            .unwrap()
            .restore_archive_snapshot(msgs, anns, seen_capacity as usize, mono_now_ms)
            .into()
    }

    pub fn register_unicast_request(
        &self,
        peer_id: Vec<u8>,
        now_ms: u64,
    ) -> Result<(), ProtocolError> {
        let id = to_peer_id(&peer_id)?;
        self.inner
            .lock()
            .unwrap()
            .tracker_mut()
            .register_unicast_request(id, now_ms);
        Ok(())
    }

    pub fn register_broadcast_request(&self, now_ms: u64) {
        self.inner
            .lock()
            .unwrap()
            .tracker_mut()
            .register_broadcast_request(now_ms);
    }

    pub fn validate_rsr(
        &self,
        responder_peer_id: Vec<u8>,
        packet: BitchatPacket,
        fragment_original_type: Option<u8>,
        now_ms: u64,
    ) -> Result<RsrValidation, ProtocolError> {
        let responder_id = to_peer_id(&responder_peer_id)?;
        let inner_pkt: wire::BitchatPacket = packet.into();
        Ok(self
            .inner
            .lock()
            .unwrap()
            .tracker_mut()
            .validate_rsr(responder_id, &inner_pkt, fragment_original_type, now_ms)
            .into())
    }

    pub fn prune_expired_requests(&self, now_ms: u64) {
        self.inner
            .lock()
            .unwrap()
            .tracker_mut()
            .prune_expired(now_ms);
    }
}

// ---------------------------------------------------------------------------
// MessageRouter (Outbox, Failover, Courier & Receipts)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TransportKind {
    BleMesh,
    WifiAware,
    Nostr,
    Courier,
    BridgeCourier,
}

impl From<TransportKind> for protocol::TransportKind {
    fn from(t: TransportKind) -> Self {
        match t {
            TransportKind::BleMesh => Self::BleMesh,
            TransportKind::WifiAware => Self::WifiAware,
            TransportKind::Nostr => Self::Nostr,
            TransportKind::Courier => Self::Courier,
            TransportKind::BridgeCourier => Self::BridgeCourier,
        }
    }
}

impl From<protocol::TransportKind> for TransportKind {
    fn from(t: protocol::TransportKind) -> Self {
        match t {
            protocol::TransportKind::BleMesh => Self::BleMesh,
            protocol::TransportKind::WifiAware => Self::WifiAware,
            protocol::TransportKind::Nostr => Self::Nostr,
            protocol::TransportKind::Courier => Self::Courier,
            protocol::TransportKind::BridgeCourier => Self::BridgeCourier,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct PeerReachability {
    pub transport: TransportKind,
    pub connected: bool,
    pub reachable: bool,
    pub prompt: bool,
    pub secure: bool,
}

impl From<PeerReachability> for protocol::PeerReachability {
    fn from(r: PeerReachability) -> Self {
        Self {
            transport: r.transport.into(),
            connected: r.connected,
            reachable: r.reachable,
            prompt: r.prompt,
            secure: r.secure,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DeliveryState {
    Sending,
    Carried,
    Sent,
    Delivered,
    Read,
    Failed,
}

impl From<protocol::DeliveryState> for DeliveryState {
    fn from(s: protocol::DeliveryState) -> Self {
        match s {
            protocol::DeliveryState::Sending => Self::Sending,
            protocol::DeliveryState::Carried => Self::Carried,
            protocol::DeliveryState::Sent => Self::Sent,
            protocol::DeliveryState::Delivered => Self::Delivered,
            protocol::DeliveryState::Read => Self::Read,
            protocol::DeliveryState::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FailureReason {
    TtlExpired,
    MaxAttemptsExceeded,
    NoCapableTransport,
}

impl From<protocol::FailureReason> for FailureReason {
    fn from(r: protocol::FailureReason) -> Self {
        match r {
            protocol::FailureReason::TtlExpired => Self::TtlExpired,
            protocol::FailureReason::MaxAttemptsExceeded => Self::MaxAttemptsExceeded,
            protocol::FailureReason::NoCapableTransport => Self::NoCapableTransport,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum RouterCommand {
    SendViaTransport {
        peer_key: String,
        message_id: String,
        content: String,
        transport: TransportKind,
    },
    DepositToCourier {
        peer_key: String,
        message_id: String,
        content: String,
        via_bridge: bool,
    },
    UpdateStatus {
        peer_key: String,
        message_id: String,
        state: DeliveryState,
    },
    DropMessage {
        peer_key: String,
        message_id: String,
        reason: FailureReason,
    },
}

impl From<protocol::RouterCommand> for RouterCommand {
    fn from(c: protocol::RouterCommand) -> Self {
        match c {
            protocol::RouterCommand::SendViaTransport {
                peer_key,
                message_id,
                content,
                transport,
            } => Self::SendViaTransport {
                peer_key,
                message_id,
                content,
                transport: transport.into(),
            },
            protocol::RouterCommand::DepositToCourier {
                peer_key,
                message_id,
                content,
                via_bridge,
            } => Self::DepositToCourier {
                peer_key,
                message_id,
                content,
                via_bridge,
            },
            protocol::RouterCommand::UpdateStatus {
                peer_key,
                message_id,
                state,
            } => Self::UpdateStatus {
                peer_key,
                message_id,
                state: state.into(),
            },
            protocol::RouterCommand::DropMessage {
                peer_key,
                message_id,
                reason,
            } => Self::DropMessage {
                peer_key,
                message_id,
                reason: reason.into(),
            },
        }
    }
}

/// Thread-safe Sans-I/O private-message outbox & failover router exported via UniFFI.
#[derive(uniffi::Object)]
pub struct MessageRouter {
    inner: Mutex<protocol::MessageRouter>,
}

#[uniffi::export]
impl MessageRouter {
    #[uniffi::constructor]
    pub fn new(message_ttl_ms: u64, failover_delay_ms: u64, max_send_attempts: u32) -> Self {
        Self {
            inner: Mutex::new(protocol::MessageRouter::new(
                message_ttl_ms,
                failover_delay_ms,
                max_send_attempts,
            )),
        }
    }

    #[uniffi::constructor]
    pub fn with_defaults() -> Self {
        Self {
            inner: Mutex::new(protocol::MessageRouter::default()),
        }
    }

    pub fn set_nostr_allowed(&self, allowed: bool) {
        self.inner.lock().unwrap().set_nostr_allowed(allowed);
    }

    pub fn set_bridge_courier_enabled(&self, enabled: bool) {
        self.inner
            .lock()
            .unwrap()
            .set_bridge_courier_enabled(enabled);
    }

    pub fn pending_count(&self) -> u64 {
        self.inner.lock().unwrap().pending_count() as u64
    }

    pub fn update_peer_reachability(
        &self,
        peer_key: String,
        reachability: Vec<PeerReachability>,
        now_ms: u64,
    ) -> Vec<RouterCommand> {
        let converted: Vec<protocol::PeerReachability> =
            reachability.into_iter().map(Into::into).collect();
        self.inner
            .lock()
            .unwrap()
            .update_peer_reachability(&peer_key, converted, now_ms)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn on_nostr_recipient_npub_changed(
        &self,
        peer_key: String,
        current_npub: String,
        now_ms: u64,
    ) -> Vec<RouterCommand> {
        self.inner
            .lock()
            .unwrap()
            .on_nostr_recipient_npub_changed(&peer_key, &current_npub, now_ms)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn send_private(
        &self,
        peer_key: String,
        message_id: String,
        content: String,
        now_ms: u64,
    ) -> Result<Vec<RouterCommand>, ProtocolError> {
        self.inner
            .lock()
            .unwrap()
            .send_private(&peer_key, &message_id, &content, now_ms)
            .map(|cmds| cmds.into_iter().map(Into::into).collect())
            .map_err(Into::into)
    }

    pub fn on_transport_sent(
        &self,
        peer_key: String,
        message_id: String,
        transport: TransportKind,
        accepted_nostr_recipient: Option<String>,
    ) -> Vec<RouterCommand> {
        self.inner
            .lock()
            .unwrap()
            .on_transport_sent(
                &peer_key,
                &message_id,
                transport.into(),
                accepted_nostr_recipient.as_deref(),
            )
            .into_iter()
            .map(Into::into)
            .collect()
    }

    /// Report that handing a message to `transport` failed. Tries another live transport, then a
    /// courier; a failed courier or bridge deposit gives its slot back.
    pub fn on_transport_failed(
        &self,
        peer_key: String,
        message_id: String,
        transport: TransportKind,
        now_ms: u64,
    ) -> Vec<RouterCommand> {
        self.inner
            .lock()
            .unwrap()
            .on_transport_failed(&peer_key, &message_id, transport.into(), now_ms)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn on_receipt(
        &self,
        peer_key: String,
        message_id: String,
        is_read: bool,
    ) -> Vec<RouterCommand> {
        self.inner
            .lock()
            .unwrap()
            .on_receipt(&peer_key, &message_id, is_read)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn tick(&self, now_ms: u64) -> Vec<RouterCommand> {
        self.inner
            .lock()
            .unwrap()
            .tick(now_ms)
            .into_iter()
            .map(Into::into)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Stateless Protocol Policy Helpers
// ---------------------------------------------------------------------------

#[uniffi::export]
pub fn protocol_default_sync_config() -> SyncConfig {
    protocol::SyncConfig::default().into()
}

#[uniffi::export]
pub fn protocol_is_timestamp_within_standard_skew(packet_timestamp_ms: u64, now_ms: u64) -> bool {
    protocol::is_timestamp_within_standard_skew(packet_timestamp_ms, now_ms)
}

#[uniffi::export]
pub fn protocol_adaptive_relay_probability(decremented_ttl: u8, network_size: u32) -> f64 {
    protocol::adaptive_relay_probability(decremented_ttl, network_size as usize)
}

#[uniffi::export]
pub fn protocol_compute_relay_ttl(
    packet_type: u8,
    incoming_ttl: u8,
    has_directed_recipient: bool,
    network_size: u32,
) -> Option<u8> {
    let msg_type = wire::MessageType::from_u8(packet_type)?;
    protocol::compute_relay_ttl(
        msg_type,
        incoming_ttl,
        has_directed_recipient,
        network_size as usize,
    )
}

#[uniffi::export]
pub fn protocol_is_gossip_syncable_type(packet_type: u8) -> bool {
    protocol::is_gossip_syncable_type(packet_type)
}

#[uniffi::export]
pub fn protocol_allows_extended_encoding_over_nostr(content: String) -> bool {
    protocol::allows_extended_encoding_over_nostr(&content)
}

#[uniffi::export]
pub fn protocol_transport_can_carry_content(transport: TransportKind, content: String) -> bool {
    protocol::transport_can_carry_content(transport.into(), &content)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NostrRouteKind {
    None,
    BitChatAcked,
    StandardNip17Plaintext,
    AccountBitChat,
}

impl From<NostrRouteKind> for protocol::NostrRouteKind {
    fn from(r: NostrRouteKind) -> Self {
        match r {
            NostrRouteKind::None => Self::None,
            NostrRouteKind::BitChatAcked => Self::BitChatAcked,
            NostrRouteKind::StandardNip17Plaintext => Self::StandardNip17Plaintext,
            NostrRouteKind::AccountBitChat => Self::AccountBitChat,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DirectMessageDecision {
    SendMesh,
    SendStandardNip17,
    SendBitChatNostr,
    SendAccountNostr,
    Queue,
    DropOversized,
}

impl From<protocol::DirectMessageDecision> for DirectMessageDecision {
    fn from(d: protocol::DirectMessageDecision) -> Self {
        match d {
            protocol::DirectMessageDecision::SendMesh => Self::SendMesh,
            protocol::DirectMessageDecision::SendStandardNip17 => Self::SendStandardNip17,
            protocol::DirectMessageDecision::SendBitChatNostr => Self::SendBitChatNostr,
            protocol::DirectMessageDecision::SendAccountNostr => Self::SendAccountNostr,
            protocol::DirectMessageDecision::Queue => Self::Queue,
            protocol::DirectMessageDecision::DropOversized => Self::DropOversized,
        }
    }
}

#[uniffi::export]
pub fn protocol_select_receipt_transport(
    reachability: Vec<PeerReachability>,
    nostr_allowed: bool,
) -> Option<TransportKind> {
    let converted: Vec<protocol::PeerReachability> =
        reachability.into_iter().map(Into::into).collect();
    protocol::select_receipt_transport(&converted, nostr_allowed).map(Into::into)
}

#[uniffi::export]
pub fn protocol_fits_standard_nip17_plaintext(content: String) -> bool {
    protocol::fits_standard_nip17_plaintext(&content)
}

#[uniffi::export]
pub fn protocol_outbox_retry_backoff_ms(send_attempts: u32, use_nostr_backoff: bool) -> u64 {
    protocol::outbox_retry_backoff_ms(send_attempts, use_nostr_backoff)
}

#[uniffi::export]
pub fn protocol_handshake_retry_backoff_ms(attempt_index: u32) -> u64 {
    protocol::handshake_retry_backoff_ms(attempt_index)
}

#[uniffi::export]
pub fn protocol_outbox_entry_is_due(
    send_attempts: u32,
    last_attempt_at_ms: u64,
    last_sent_via_nostr: bool,
    now_ms: u64,
    via_nostr: bool,
    max_send_attempts: u32,
) -> bool {
    protocol::outbox_entry_is_due(
        send_attempts,
        last_attempt_at_ms,
        last_sent_via_nostr,
        now_ms,
        via_nostr,
        max_send_attempts,
    )
}

#[uniffi::export]
pub fn protocol_outbox_entry_is_expired(
    enqueued_at_ms: u64,
    send_attempts: u32,
    last_attempt_at_ms: u64,
    last_sent_via_nostr: bool,
    now_ms: u64,
    ttl_ms: u64,
    max_send_attempts: u32,
) -> bool {
    protocol::outbox_entry_is_expired(
        enqueued_at_ms,
        send_attempts,
        last_attempt_at_ms,
        last_sent_via_nostr,
        now_ms,
        ttl_ms,
        max_send_attempts,
    )
}

#[uniffi::export]
pub fn protocol_select_dm_route(
    mesh_ready: bool,
    nostr_ready: bool,
    nostr_route: NostrRouteKind,
    content: String,
) -> DirectMessageDecision {
    protocol::select_dm_route(mesh_ready, nostr_ready, nostr_route.into(), &content).into()
}

#[uniffi::export]
pub fn protocol_is_broadcast_packet(packet: BitchatPacket) -> bool {
    let inner: wire::BitchatPacket = packet.into();
    protocol::is_broadcast_packet(&inner)
}

#[uniffi::export]
pub fn protocol_broadcast_max_age_ms(packet_type: u8) -> Option<u64> {
    protocol::broadcast_max_age_ms(packet_type)
}

#[uniffi::export]
pub fn protocol_is_fresh_broadcast_packet(packet: BitchatPacket, now_ms: u64) -> bool {
    let inner: wire::BitchatPacket = packet.into();
    protocol::is_fresh_broadcast_packet(&inner, now_ms)
}

#[uniffi::export]
pub fn protocol_broadcast_packet_expires_at_ms(packet: BitchatPacket) -> Option<u64> {
    let inner: wire::BitchatPacket = packet.into();
    protocol::broadcast_packet_expires_at_ms(&inner)
}

#[uniffi::export]
pub fn protocol_group_message_has_envelope_shape(payload: Vec<u8>) -> bool {
    protocol::group_message_has_envelope_shape(&payload)
}

#[uniffi::export]
pub fn protocol_group_message_is_silent_telemetry(payload: Vec<u8>) -> bool {
    protocol::group_message_is_silent_telemetry(&payload)
}

#[uniffi::export]
pub fn protocol_group_message_is_acceptable(packet: BitchatPacket, now_ms: u64) -> bool {
    let inner: wire::BitchatPacket = packet.into();
    protocol::group_message_is_acceptable(&inner, now_ms)
}

// ---------------------------------------------------------------------------
// Anti-Spam Filter (Rate Limiting + Repetition Detection)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SpamVerdict {
    Allowed,
    MessageRate,
    CharacterRate,
    LinkRate,
    RepeatedMessage,
    RepeatedAcrossUsers,
    RepeatedCharacters,
}

impl From<protocol::SpamVerdict> for SpamVerdict {
    fn from(v: protocol::SpamVerdict) -> Self {
        match v {
            protocol::SpamVerdict::Allowed => Self::Allowed,
            protocol::SpamVerdict::MessageRate => Self::MessageRate,
            protocol::SpamVerdict::CharacterRate => Self::CharacterRate,
            protocol::SpamVerdict::LinkRate => Self::LinkRate,
            protocol::SpamVerdict::RepeatedMessage => Self::RepeatedMessage,
            protocol::SpamVerdict::RepeatedAcrossUsers => Self::RepeatedAcrossUsers,
            protocol::SpamVerdict::RepeatedCharacters => Self::RepeatedCharacters,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct TokenBucketConfig {
    pub capacity: f64,
    pub refill_per_second: f64,
}

impl From<protocol::TokenBucketConfig> for TokenBucketConfig {
    fn from(c: protocol::TokenBucketConfig) -> Self {
        Self {
            capacity: c.capacity,
            refill_per_second: c.refill_per_second,
        }
    }
}

impl From<TokenBucketConfig> for protocol::TokenBucketConfig {
    fn from(c: TokenBucketConfig) -> Self {
        Self {
            capacity: c.capacity,
            refill_per_second: c.refill_per_second,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct RepetitionConfig {
    pub min_repeated_characters_length: u32,
    pub repeated_characters_threshold: f64,
    pub min_repeated_message_length: u32,
    pub repeated_message_similarity: f64,
    pub allowed_repeats: u32,
    pub cross_user_allowed_repeats: u32,
    pub cross_user_min_length: u32,
    pub cross_user_history_size: u32,
    pub cross_user_max_comparisons: u32,
    pub cross_user_max_alignments: u32,
    pub history_size: u32,
    pub history_window_ms: i64,
    pub max_analyzed_length: u32,
    pub max_compared_length: u32,
    pub max_alignment_peaks: u32,
    pub min_peak_run: u32,
    pub min_shared_trigrams: f64,
}

impl From<protocol::RepetitionConfig> for RepetitionConfig {
    fn from(r: protocol::RepetitionConfig) -> Self {
        Self {
            min_repeated_characters_length: r.min_repeated_characters_length as u32,
            repeated_characters_threshold: r.repeated_characters_threshold,
            min_repeated_message_length: r.min_repeated_message_length as u32,
            repeated_message_similarity: r.repeated_message_similarity,
            allowed_repeats: r.allowed_repeats as u32,
            cross_user_allowed_repeats: r.cross_user_allowed_repeats as u32,
            cross_user_min_length: r.cross_user_min_length as u32,
            cross_user_history_size: r.cross_user_history_size as u32,
            cross_user_max_comparisons: r.cross_user_max_comparisons as u32,
            cross_user_max_alignments: r.cross_user_max_alignments as u32,
            history_size: r.history_size as u32,
            history_window_ms: r.history_window_ms,
            max_analyzed_length: r.max_analyzed_length as u32,
            max_compared_length: r.max_compared_length as u32,
            max_alignment_peaks: r.max_alignment_peaks as u32,
            min_peak_run: r.min_peak_run as u32,
            min_shared_trigrams: r.min_shared_trigrams,
        }
    }
}

impl From<RepetitionConfig> for protocol::RepetitionConfig {
    fn from(r: RepetitionConfig) -> Self {
        Self {
            min_repeated_characters_length: r.min_repeated_characters_length as usize,
            repeated_characters_threshold: r.repeated_characters_threshold,
            min_repeated_message_length: r.min_repeated_message_length as usize,
            repeated_message_similarity: r.repeated_message_similarity,
            allowed_repeats: r.allowed_repeats as usize,
            cross_user_allowed_repeats: r.cross_user_allowed_repeats as usize,
            cross_user_min_length: r.cross_user_min_length as usize,
            cross_user_history_size: r.cross_user_history_size as usize,
            cross_user_max_comparisons: r.cross_user_max_comparisons as usize,
            cross_user_max_alignments: r.cross_user_max_alignments as usize,
            history_size: r.history_size as usize,
            history_window_ms: r.history_window_ms,
            max_analyzed_length: r.max_analyzed_length as usize,
            max_compared_length: r.max_compared_length as usize,
            max_alignment_peaks: r.max_alignment_peaks as usize,
            min_peak_run: r.min_peak_run as usize,
            min_shared_trigrams: r.min_shared_trigrams,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct SpamFilterConfig {
    pub message_bucket: TokenBucketConfig,
    pub character_bucket: TokenBucketConfig,
    pub link_bucket: TokenBucketConfig,
    pub repetition: RepetitionConfig,
    pub max_backdate_ms: i64,
    pub max_tracked_senders: u32,
    pub max_remembered_verdicts: u32,
}

impl From<protocol::SpamFilterConfig> for SpamFilterConfig {
    fn from(c: protocol::SpamFilterConfig) -> Self {
        Self {
            message_bucket: c.message_bucket.into(),
            character_bucket: c.character_bucket.into(),
            link_bucket: c.link_bucket.into(),
            repetition: c.repetition.into(),
            max_backdate_ms: c.max_backdate_ms,
            max_tracked_senders: c.max_tracked_senders as u32,
            max_remembered_verdicts: c.max_remembered_verdicts as u32,
        }
    }
}

impl From<SpamFilterConfig> for protocol::SpamFilterConfig {
    fn from(c: SpamFilterConfig) -> Self {
        Self {
            message_bucket: c.message_bucket.into(),
            character_bucket: c.character_bucket.into(),
            link_bucket: c.link_bucket.into(),
            repetition: c.repetition.into(),
            max_backdate_ms: c.max_backdate_ms,
            max_tracked_senders: c.max_tracked_senders as usize,
            max_remembered_verdicts: c.max_remembered_verdicts as usize,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct SpamAlignmentPeak {
    pub shift: i32,
    pub matches: u32,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct SpamTextAlignment {
    pub peaks: Vec<SpamAlignmentPeak>,
    pub matches: u32,
    pub score: f64,
}

/// Thread-safe stateful anti-spam filter exported via UniFFI.
#[derive(uniffi::Object)]
pub struct SpamFilter {
    inner: Mutex<protocol::SpamFilter>,
}

#[uniffi::export]
impl SpamFilter {
    #[uniffi::constructor]
    pub fn new(config: SpamFilterConfig) -> Self {
        Self {
            inner: Mutex::new(protocol::SpamFilter::new(config.into())),
        }
    }

    #[uniffi::constructor]
    pub fn with_defaults() -> Self {
        Self {
            inner: Mutex::new(protocol::SpamFilter::default()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.lock().unwrap().is_enabled()
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.inner.lock().unwrap().set_enabled(enabled);
    }

    pub fn config(&self) -> SpamFilterConfig {
        self.inner.lock().unwrap().config().into()
    }

    pub fn set_config(&self, config: SpamFilterConfig) {
        self.inner.lock().unwrap().set_config(config.into());
    }

    pub fn reset(&self) {
        self.inner.lock().unwrap().reset();
    }

    pub fn was_hidden(&self, message_id: String) -> bool {
        self.inner.lock().unwrap().was_hidden(&message_id)
    }

    pub fn check(
        &self,
        sender_key: String,
        message_id: String,
        content: String,
        timestamp_ms: i64,
        now_ms: i64,
        is_text: bool,
    ) -> SpamVerdict {
        self.inner
            .lock()
            .unwrap()
            .check(
                &sender_key,
                &message_id,
                &content,
                timestamp_ms,
                now_ms,
                is_text,
            )
            .into()
    }
}

#[uniffi::export]
pub fn spam_default_config() -> SpamFilterConfig {
    protocol::SpamFilterConfig::default().into()
}

#[uniffi::export]
pub fn spam_count_links(text: String) -> u32 {
    protocol::count_links(&text) as u32
}

#[uniffi::export]
pub fn spam_normalize_text(text: String, max_length: u32) -> Vec<u32> {
    protocol::normalize_text(&text, max_length as usize)
}

#[uniffi::export]
pub fn spam_self_similarity(code_points: Vec<u32>) -> f64 {
    protocol::self_similarity(&code_points)
}

#[uniffi::export]
pub fn spam_self_similarity_reaches(code_points: Vec<u32>, threshold: f64) -> bool {
    protocol::self_similarity_reaches(&code_points, threshold)
}

#[uniffi::export]
pub fn spam_align_texts(
    a: Vec<u32>,
    b: Vec<u32>,
    max_peaks: u32,
    min_run: u32,
) -> SpamTextAlignment {
    let aligned = protocol::align_texts(&a, &b, max_peaks as usize, min_run as usize);
    SpamTextAlignment {
        peaks: aligned
            .peaks
            .into_iter()
            .map(|p| SpamAlignmentPeak {
                shift: p.shift,
                matches: p.matches,
            })
            .collect(),
        matches: aligned.matches,
        score: aligned.score,
    }
}

#[uniffi::export]
pub fn spam_cross_similarity(a: Vec<u32>, b: Vec<u32>, max_peaks: u32, min_run: u32) -> f64 {
    protocol::cross_similarity(&a, &b, max_peaks as usize, min_run as usize)
}

#[uniffi::export]
pub fn spam_trigrams(code_points: Vec<u32>) -> Vec<i32> {
    protocol::trigrams(&code_points)
}

#[uniffi::export]
pub fn spam_trigram_overlap(a: Vec<i32>, b: Vec<i32>) -> f64 {
    protocol::trigram_overlap(&a, &b)
}

#[uniffi::export]
pub fn spam_is_reaction_control(content: String) -> bool {
    protocol::is_reaction_control(&content)
}

// ---------------------------------------------------------------------------
// Direct-Link Noise Auth, Rate Limiter, Packet Security & Private Media Policy
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LinkOwnerRef {
    pub link_id: String,
    pub relay_address: String,
}

impl From<protocol::LinkOwnerRef> for LinkOwnerRef {
    fn from(r: protocol::LinkOwnerRef) -> Self {
        Self {
            link_id: r.link_id,
            relay_address: r.relay_address,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RevalidationReservation {
    pub link_id: String,
    pub peer_id: String,
    pub timestamp_ms: u64,
    pub previous_peer_id: Option<String>,
    pub previous_timestamp_ms: Option<u64>,
}

impl From<protocol::RevalidationReservation> for RevalidationReservation {
    fn from(r: protocol::RevalidationReservation) -> Self {
        Self {
            link_id: r.link_id,
            peer_id: r.peer_id,
            timestamp_ms: r.timestamp_ms,
            previous_peer_id: r.previous_peer_id,
            previous_timestamp_ms: r.previous_timestamp_ms,
        }
    }
}

impl From<RevalidationReservation> for protocol::RevalidationReservation {
    fn from(r: RevalidationReservation) -> Self {
        Self {
            link_id: r.link_id,
            peer_id: r.peer_id,
            timestamp_ms: r.timestamp_ms,
            previous_peer_id: r.previous_peer_id,
            previous_timestamp_ms: r.previous_timestamp_ms,
        }
    }
}

/// Thread-safe per-link Noise authentication proof & reconnect revalidation state.
#[derive(uniffi::Object)]
pub struct LinkAuthState {
    inner: Mutex<protocol::LinkAuthState>,
}

#[uniffi::export]
impl LinkAuthState {
    #[uniffi::constructor]
    pub fn new(minimum_retry_interval_ms: u64) -> Self {
        Self {
            inner: Mutex::new(protocol::LinkAuthState::new(minimum_retry_interval_ms)),
        }
    }

    #[uniffi::constructor]
    pub fn with_defaults() -> Self {
        Self {
            inner: Mutex::new(protocol::LinkAuthState::default()),
        }
    }

    pub fn mark_authenticated(&self, link_id: String, relay_address: String, peer_id: String) {
        self.inner
            .lock()
            .unwrap()
            .mark_authenticated(link_id, relay_address, peer_id);
    }

    pub fn is_authenticated(&self, link_id: String, peer_id: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .is_authenticated(&link_id, &peer_id)
    }

    pub fn authenticated_links_for_peer(&self, peer_id: String) -> Vec<LinkOwnerRef> {
        self.inner
            .lock()
            .unwrap()
            .authenticated_links_for_peer(&peer_id)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn retire_link(&self, link_id: String) {
        self.inner.lock().unwrap().retire_link(&link_id);
    }

    pub fn retire_peer_proofs(&self, peer_id: String) {
        self.inner.lock().unwrap().retire_peer_proofs(&peer_id);
    }

    pub fn retire_links_owned_by(&self, peer_id: String) -> Vec<String> {
        self.inner.lock().unwrap().retire_links_owned_by(&peer_id)
    }

    pub fn remove_all(&self) {
        self.inner.lock().unwrap().remove_all();
    }

    pub fn clear_all_including_cooldowns(&self) {
        self.inner.lock().unwrap().clear_all_including_cooldowns();
    }

    pub fn reserve_revalidation(
        &self,
        link_id: String,
        peer_id: String,
        has_established_session: bool,
        covering_link_id: Option<String>,
        now_ms: u64,
    ) -> Option<RevalidationReservation> {
        self.inner
            .lock()
            .unwrap()
            .reserve_revalidation(
                &link_id,
                &peer_id,
                has_established_session,
                covering_link_id.as_deref(),
                now_ms,
            )
            .map(Into::into)
    }

    pub fn release_revalidation(&self, reservation: RevalidationReservation) {
        let inner: protocol::RevalidationReservation = reservation.into();
        self.inner.lock().unwrap().release_revalidation(&inner);
    }

    pub fn permit_rebind(&self, link_uuid: String, now_ms: u64, cooldown_ms: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .permit_rebind(&link_uuid, now_ms, cooldown_ms)
    }

    pub fn permit_redundant_retirement(
        &self,
        peer_id: String,
        now_ms: u64,
        cooldown_ms: u64,
    ) -> bool {
        self.inner
            .lock()
            .unwrap()
            .permit_redundant_retirement(&peer_id, now_ms, cooldown_ms)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NoiseRateLimitConfig {
    pub handshake_window_ms: u64,
    pub max_global_handshakes: u32,
    pub max_peer_handshakes: u32,
    pub message_window_ms: u64,
    pub max_global_messages: u32,
    pub max_peer_messages: u32,
}

impl From<NoiseRateLimitConfig> for protocol::NoiseRateLimitConfig {
    fn from(c: NoiseRateLimitConfig) -> Self {
        Self {
            handshake_window_ms: c.handshake_window_ms,
            max_global_handshakes: c.max_global_handshakes as usize,
            max_peer_handshakes: c.max_peer_handshakes as usize,
            message_window_ms: c.message_window_ms,
            max_global_messages: c.max_global_messages as usize,
            max_peer_messages: c.max_peer_messages as usize,
        }
    }
}

#[derive(uniffi::Object)]
pub struct NoiseRateLimiter {
    inner: Mutex<protocol::NoiseRateLimiter>,
}

#[uniffi::export]
impl NoiseRateLimiter {
    #[uniffi::constructor]
    pub fn new(config: NoiseRateLimitConfig) -> Self {
        Self {
            inner: Mutex::new(protocol::NoiseRateLimiter::new(config.into())),
        }
    }

    #[uniffi::constructor]
    pub fn with_defaults() -> Self {
        Self {
            inner: Mutex::new(protocol::NoiseRateLimiter::default()),
        }
    }

    pub fn allow_handshake(&self, peer_id: String, now_ms: u64) -> bool {
        self.inner.lock().unwrap().allow_handshake(&peer_id, now_ms)
    }

    pub fn allow_message(&self, peer_id: String, now_ms: u64) -> bool {
        self.inner.lock().unwrap().allow_message(&peer_id, now_ms)
    }

    pub fn reset_peer(&self, peer_id: String) {
        self.inner.lock().unwrap().reset_peer(&peer_id);
    }

    pub fn reset_all(&self) {
        self.inner.lock().unwrap().reset_all();
    }

    pub fn tracked_handshake_peer_count(&self) -> u32 {
        self.inner.lock().unwrap().tracked_handshake_peer_count() as u32
    }

    pub fn tracked_message_peer_count(&self) -> u32 {
        self.inner.lock().unwrap().tracked_message_peer_count() as u32
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AnnouncementPreflight {
    pub announcement: AnnouncementPacket,
    pub canonical_signing_bytes: Vec<u8>,
    pub signing_preimages: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PeerStateProofStatus {
    Missing,
    Awaiting,
    TimedOut,
    Proven { supports_private_media: bool },
}

impl From<PeerStateProofStatus> for protocol::PeerStateProofStatus {
    fn from(s: PeerStateProofStatus) -> Self {
        match s {
            PeerStateProofStatus::Missing => Self::Missing,
            PeerStateProofStatus::Awaiting => Self::Awaiting,
            PeerStateProofStatus::TimedOut => Self::TimedOut,
            PeerStateProofStatus::Proven {
                supports_private_media,
            } => Self::Proven {
                supports_private_media,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PrivateMediaSendDecision {
    NeedsHandshake,
    AwaitingPeerState,
    Encrypted,
    RequiresLegacyConsent,
    BlockedPinnedUnsupported,
    BlockedPinnedTimedOut,
}

impl From<protocol::PrivateMediaSendDecision> for PrivateMediaSendDecision {
    fn from(d: protocol::PrivateMediaSendDecision) -> Self {
        match d {
            protocol::PrivateMediaSendDecision::NeedsHandshake => Self::NeedsHandshake,
            protocol::PrivateMediaSendDecision::AwaitingPeerState => Self::AwaitingPeerState,
            protocol::PrivateMediaSendDecision::Encrypted => Self::Encrypted,
            protocol::PrivateMediaSendDecision::RequiresLegacyConsent => {
                Self::RequiresLegacyConsent
            }
            protocol::PrivateMediaSendDecision::BlockedPinnedUnsupported => {
                Self::BlockedPinnedUnsupported
            }
            protocol::PrivateMediaSendDecision::BlockedPinnedTimedOut => {
                Self::BlockedPinnedTimedOut
            }
        }
    }
}

#[uniffi::export]
pub fn protocol_packet_requires_signature(packet_type: u8) -> bool {
    protocol::packet_requires_signature(packet_type)
}

#[uniffi::export]
pub fn protocol_validate_packet_timestamp(
    packet_type: u8,
    packet_timestamp_ms: u64,
    now_ms: u64,
) -> bool {
    protocol::validate_packet_timestamp(packet_type, packet_timestamp_ms, now_ms)
}

#[uniffi::export]
pub fn protocol_validate_announcement_timestamp(
    packet_timestamp_ms: u64,
    now_ms: u64,
    allow_historical: bool,
) -> bool {
    protocol::validate_announcement_timestamp(packet_timestamp_ms, now_ms, allow_historical)
}

#[uniffi::export]
pub fn protocol_is_fresh_direct_announce_duplicate_allowed(
    packet_type: u8,
    ttl: u8,
    max_ttl: u8,
) -> bool {
    protocol::is_fresh_direct_announce_duplicate_allowed(packet_type, ttl, max_ttl)
}

#[uniffi::export]
pub fn protocol_should_drop_bridged_local_noise_packet(
    packet_type: u8,
    sender_id: Vec<u8>,
    recipient_id: Option<Vec<u8>>,
    local_peer_id: Vec<u8>,
    is_direct_recipient: bool,
) -> bool {
    protocol::should_drop_bridged_local_noise_packet(
        packet_type,
        &sender_id,
        recipient_id.as_deref(),
        &local_peer_id,
        is_direct_recipient,
    )
}

#[uniffi::export]
pub fn protocol_preflight_announcement_identity(
    packet: BitchatPacket,
    claimed_peer_id: String,
    now_ms: u64,
    allow_historical: bool,
) -> Option<AnnouncementPreflight> {
    let inner_pkt: wire::BitchatPacket = packet.into();
    protocol::preflight_announcement_identity(
        &inner_pkt,
        &claimed_peer_id,
        now_ms,
        allow_historical,
    )
    .map(|p| AnnouncementPreflight {
        announcement: p.announcement.into(),
        canonical_signing_bytes: p.canonical_signing_bytes,
        signing_preimages: p.signing_preimages,
    })
}

#[uniffi::export]
pub fn protocol_evaluate_private_media_send_policy(
    has_valid_authenticated_session: bool,
    peer_state_status: PeerStateProofStatus,
    is_private_media_pinned: bool,
) -> PrivateMediaSendDecision {
    protocol::evaluate_private_media_send_policy(
        has_valid_authenticated_session,
        peer_state_status.into(),
        is_private_media_pinned,
    )
    .into()
}

// ---------------------------------------------------------------------------
// Authenticated Peer-State (0x21) Generation Coordinator & Private Media Framing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PeerStateCoordinatorStatus {
    Missing,
    Awaiting,
    TimedOut,
    Proven { state: AuthenticatedPeerStatePacket },
}

impl From<protocol::PeerStateCoordinatorStatus> for PeerStateCoordinatorStatus {
    fn from(s: protocol::PeerStateCoordinatorStatus) -> Self {
        match s {
            protocol::PeerStateCoordinatorStatus::Missing => Self::Missing,
            protocol::PeerStateCoordinatorStatus::Awaiting => Self::Awaiting,
            protocol::PeerStateCoordinatorStatus::TimedOut => Self::TimedOut,
            protocol::PeerStateCoordinatorStatus::Proven(state) => Self::Proven {
                state: state.into(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PeerStateInstallOutcome {
    Invalid,
    AlreadyTracked {
        generation_seq: u64,
        fingerprint: String,
        status: PeerStateCoordinatorStatus,
    },
    Installed {
        generation_seq: u64,
        fingerprint: String,
    },
}

impl From<protocol::PeerStateInstallOutcome> for PeerStateInstallOutcome {
    fn from(o: protocol::PeerStateInstallOutcome) -> Self {
        match o {
            protocol::PeerStateInstallOutcome::Invalid => Self::Invalid,
            protocol::PeerStateInstallOutcome::AlreadyTracked {
                generation_seq,
                fingerprint,
                status,
            } => Self::AlreadyTracked {
                generation_seq,
                fingerprint,
                status: status.into(),
            },
            protocol::PeerStateInstallOutcome::Installed {
                generation_seq,
                fingerprint,
            } => Self::Installed {
                generation_seq,
                fingerprint,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PeerStateReceivePreflight {
    Reject,
    AlreadyProvenIdempotent,
    NeedsPersist {
        generation_seq: u64,
        fingerprint: String,
    },
}

impl From<protocol::PeerStateReceivePreflight> for PeerStateReceivePreflight {
    fn from(p: protocol::PeerStateReceivePreflight) -> Self {
        match p {
            protocol::PeerStateReceivePreflight::Reject => Self::Reject,
            protocol::PeerStateReceivePreflight::AlreadyProvenIdempotent => {
                Self::AlreadyProvenIdempotent
            }
            protocol::PeerStateReceivePreflight::NeedsPersist {
                generation_seq,
                fingerprint,
            } => Self::NeedsPersist {
                generation_seq,
                fingerprint,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PeerStateCommitOutcome {
    Rejected,
    Committed { should_echo: bool },
}

impl From<protocol::PeerStateCommitOutcome> for PeerStateCommitOutcome {
    fn from(c: protocol::PeerStateCommitOutcome) -> Self {
        match c {
            protocol::PeerStateCommitOutcome::Rejected => Self::Rejected,
            protocol::PeerStateCommitOutcome::Committed { should_echo } => {
                Self::Committed { should_echo }
            }
        }
    }
}

/// Thread-safe generation-scoped state machine for Noise payload `0x21` peer-state proofs.
#[derive(uniffi::Object)]
pub struct PeerStateCoordinatorState {
    inner: Mutex<protocol::PeerStateCoordinatorState>,
}

#[uniffi::export]
impl PeerStateCoordinatorState {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(protocol::PeerStateCoordinatorState::new()),
        }
    }

    pub fn install_or_get_session(
        &self,
        peer_id: String,
        remote_static: Vec<u8>,
        session_token: Vec<u8>,
    ) -> PeerStateInstallOutcome {
        self.inner
            .lock()
            .unwrap()
            .install_or_get_session(&peer_id, &remote_static, &session_token)
            .into()
    }

    pub fn mark_timed_out(&self, peer_id: String, generation_seq: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .mark_timed_out(&peer_id, generation_seq)
    }

    pub fn is_generation_awaiting(&self, peer_id: String, generation_seq: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .is_generation_awaiting(&peer_id, generation_seq)
    }

    pub fn preflight_receive(
        &self,
        peer_id: String,
        remote_static: Vec<u8>,
        session_token: Vec<u8>,
        state: AuthenticatedPeerStatePacket,
    ) -> PeerStateReceivePreflight {
        let inner_state: wire::AuthenticatedPeerStatePacket = state.into();
        self.inner
            .lock()
            .unwrap()
            .preflight_receive(&peer_id, &remote_static, &session_token, &inner_state)
            .into()
    }

    pub fn commit_received(
        &self,
        peer_id: String,
        generation_seq: u64,
        state: AuthenticatedPeerStatePacket,
    ) -> PeerStateCommitOutcome {
        let inner_state: wire::AuthenticatedPeerStatePacket = state.into();
        self.inner
            .lock()
            .unwrap()
            .commit_received(&peer_id, generation_seq, inner_state)
            .into()
    }

    pub fn status(
        &self,
        peer_id: String,
        remote_static: Vec<u8>,
        session_token: Vec<u8>,
    ) -> PeerStateCoordinatorStatus {
        self.inner
            .lock()
            .unwrap()
            .status(&peer_id, &remote_static, &session_token)
            .into()
    }

    pub fn clear(&self, peer_id: String) -> bool {
        self.inner.lock().unwrap().clear(&peer_id)
    }

    pub fn clear_all(&self) {
        self.inner.lock().unwrap().clear_all();
    }
}

impl Default for PeerStateCoordinatorState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PrivateMediaWireMode {
    EncryptedNoise0x20,
    SignedDirectedRaw0x22,
}

impl From<protocol::PrivateMediaWireMode> for PrivateMediaWireMode {
    fn from(m: protocol::PrivateMediaWireMode) -> Self {
        match m {
            protocol::PrivateMediaWireMode::EncryptedNoise0x20 => Self::EncryptedNoise0x20,
            protocol::PrivateMediaWireMode::SignedDirectedRaw0x22 => Self::SignedDirectedRaw0x22,
        }
    }
}

impl From<PrivateMediaWireMode> for protocol::PrivateMediaWireMode {
    fn from(m: PrivateMediaWireMode) -> Self {
        match m {
            PrivateMediaWireMode::EncryptedNoise0x20 => Self::EncryptedNoise0x20,
            PrivateMediaWireMode::SignedDirectedRaw0x22 => Self::SignedDirectedRaw0x22,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PrivateMediaTransferPlan {
    UseWireMode { mode: PrivateMediaWireMode },
    RequiresLegacyConsent,
    NeedsHandshake,
    AwaitingPeerState,
    RejectedPayloadTooLarge,
    RejectedBlockedPinnedUnsupported,
    RejectedBlockedPinnedTimedOut,
}

impl From<protocol::PrivateMediaTransferPlan> for PrivateMediaTransferPlan {
    fn from(p: protocol::PrivateMediaTransferPlan) -> Self {
        match p {
            protocol::PrivateMediaTransferPlan::UseWireMode(mode) => {
                Self::UseWireMode { mode: mode.into() }
            }
            protocol::PrivateMediaTransferPlan::RequiresLegacyConsent => {
                Self::RequiresLegacyConsent
            }
            protocol::PrivateMediaTransferPlan::NeedsHandshake => Self::NeedsHandshake,
            protocol::PrivateMediaTransferPlan::AwaitingPeerState => Self::AwaitingPeerState,
            protocol::PrivateMediaTransferPlan::RejectedPayloadTooLarge => {
                Self::RejectedPayloadTooLarge
            }
            protocol::PrivateMediaTransferPlan::RejectedBlockedPinnedUnsupported => {
                Self::RejectedBlockedPinnedUnsupported
            }
            protocol::PrivateMediaTransferPlan::RejectedBlockedPinnedTimedOut => {
                Self::RejectedBlockedPinnedTimedOut
            }
        }
    }
}

impl From<PrivateMediaSendDecision> for protocol::PrivateMediaSendDecision {
    fn from(d: PrivateMediaSendDecision) -> Self {
        match d {
            PrivateMediaSendDecision::NeedsHandshake => Self::NeedsHandshake,
            PrivateMediaSendDecision::AwaitingPeerState => Self::AwaitingPeerState,
            PrivateMediaSendDecision::Encrypted => Self::Encrypted,
            PrivateMediaSendDecision::RequiresLegacyConsent => Self::RequiresLegacyConsent,
            PrivateMediaSendDecision::BlockedPinnedUnsupported => Self::BlockedPinnedUnsupported,
            PrivateMediaSendDecision::BlockedPinnedTimedOut => Self::BlockedPinnedTimedOut,
        }
    }
}

#[uniffi::export]
pub fn protocol_validate_authenticated_peer_session(
    peer_id: String,
    remote_static: Vec<u8>,
    session_token: Vec<u8>,
) -> Option<String> {
    protocol::validate_authenticated_peer_session(&peer_id, &remote_static, &session_token)
}

#[uniffi::export]
pub fn protocol_private_media_payload_upper_bound(
    max_fragments: u32,
    max_fragment_size: u32,
) -> u64 {
    protocol::private_media_payload_upper_bound(max_fragments, max_fragment_size)
}

#[uniffi::export]
pub fn protocol_plan_private_media_transfer(
    content_len: u64,
    max_fragments: u32,
    max_fragment_size: u32,
    policy: PrivateMediaSendDecision,
    allow_legacy_fallback: bool,
) -> PrivateMediaTransferPlan {
    protocol::plan_private_media_transfer(
        content_len,
        max_fragments,
        max_fragment_size,
        policy.into(),
        allow_legacy_fallback,
    )
    .into()
}

#[uniffi::export]
pub fn protocol_private_media_packet_version(mode: PrivateMediaWireMode, payload_len: u64) -> u8 {
    protocol::private_media_packet_version(mode.into(), payload_len)
}

#[uniffi::export]
pub fn protocol_private_media_packet_type(mode: PrivateMediaWireMode) -> u8 {
    protocol::private_media_packet_type(mode.into())
}

#[uniffi::export]
pub fn protocol_private_media_message_id_for_mode(
    mode: PrivateMediaWireMode,
    sender_peer_id: String,
    recipient_peer_id: String,
    file_name: String,
) -> Option<String> {
    protocol::private_media_message_id_for_mode(
        mode.into(),
        &sender_peer_id,
        &recipient_peer_id,
        &file_name,
    )
}

#[uniffi::export]
pub fn protocol_private_media_fragments_within_limit(
    fragment_count: u32,
    max_fragments: u32,
) -> bool {
    protocol::private_media_fragments_within_limit(fragment_count, max_fragments)
}

// ---------------------------------------------------------------------------
// IRC Slash-Command Parser, Suggestions & Mention Autocomplete
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ParsedSlashCommand {
    Join {
        channel: Option<String>,
        password: Option<String>,
    },
    Message {
        target: Option<String>,
        message: Option<String>,
    },
    Pay {
        raw_token: Option<String>,
        public_confirmed: bool,
    },
    Who,
    Clear,
    Pass {
        password: Option<String>,
    },
    Block {
        target: Option<String>,
    },
    Unblock {
        target: Option<String>,
    },
    Hug {
        target: Option<String>,
    },
    Slap {
        target: Option<String>,
    },
    Channels,
    Group {
        arguments: Vec<String>,
    },
    Unknown {
        command: String,
    },
}

impl From<protocol::ParsedSlashCommand> for ParsedSlashCommand {
    fn from(cmd: protocol::ParsedSlashCommand) -> Self {
        match cmd {
            protocol::ParsedSlashCommand::Join { channel, password } => {
                Self::Join { channel, password }
            }
            protocol::ParsedSlashCommand::Message { target, message } => {
                Self::Message { target, message }
            }
            protocol::ParsedSlashCommand::Pay {
                raw_token,
                public_confirmed,
            } => Self::Pay {
                raw_token,
                public_confirmed,
            },
            protocol::ParsedSlashCommand::Who => Self::Who,
            protocol::ParsedSlashCommand::Clear => Self::Clear,
            protocol::ParsedSlashCommand::Pass { password } => Self::Pass { password },
            protocol::ParsedSlashCommand::Block { target } => Self::Block { target },
            protocol::ParsedSlashCommand::Unblock { target } => Self::Unblock { target },
            protocol::ParsedSlashCommand::Hug { target } => Self::Hug { target },
            protocol::ParsedSlashCommand::Slap { target } => Self::Slap { target },
            protocol::ParsedSlashCommand::Channels => Self::Channels,
            protocol::ParsedSlashCommand::Group { arguments } => Self::Group { arguments },
            protocol::ParsedSlashCommand::Unknown { command } => Self::Unknown { command },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CommandSuggestion {
    pub command: String,
    pub aliases: Vec<String>,
    pub syntax: Option<String>,
    pub description: String,
}

impl From<protocol::CommandSuggestion> for CommandSuggestion {
    fn from(s: protocol::CommandSuggestion) -> Self {
        Self {
            command: s.command,
            aliases: s.aliases,
            syntax: s.syntax,
            description: s.description,
        }
    }
}

#[uniffi::export]
pub fn protocol_parse_slash_command(raw: String) -> Option<ParsedSlashCommand> {
    protocol::parse_slash_command(&raw).map(Into::into)
}

#[uniffi::export]
pub fn protocol_is_geohash_command_context(
    is_location_channel: bool,
    selected_private_peer: Option<String>,
) -> bool {
    protocol::is_geohash_command_context(is_location_channel, selected_private_peer.as_deref())
}

#[uniffi::export]
pub fn protocol_command_suggestions(
    input: String,
    in_named_channel: bool,
    is_location_channel: bool,
    selected_private_peer: Option<String>,
) -> Vec<CommandSuggestion> {
    protocol::command_suggestions(
        &input,
        in_named_channel,
        is_location_channel,
        selected_private_peer.as_deref(),
    )
    .into_iter()
    .map(Into::into)
    .collect()
}

#[uniffi::export]
pub fn protocol_is_unannounced_nickname(display_name: String) -> bool {
    protocol::is_unannounced_nickname(&display_name)
}

#[uniffi::export]
pub fn protocol_extract_mention_query(input: String) -> Option<String> {
    protocol::extract_mention_query(&input)
}

#[uniffi::export]
pub fn protocol_apply_mention_suggestion(current_text: String, nickname: String) -> String {
    protocol::apply_mention_suggestion(&current_text, &nickname)
}

#[uniffi::export]
pub fn protocol_filter_mention_candidates(candidates: Vec<String>, query: String) -> Vec<String> {
    protocol::filter_mention_candidates(&candidates, &query)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct IncomingFileDeliveryPlan {
    pub is_private_message: bool,
    pub should_track_for_sync: bool,
}

#[uniffi::export]
pub fn protocol_is_file_transfer_self_echo(
    sender_id: Vec<u8>,
    local_peer_id: Vec<u8>,
    is_rsr: bool,
    ttl: u8,
) -> bool {
    let (Ok(s), Ok(l)) = (
        <[u8; 8]>::try_from(sender_id.as_slice()),
        <[u8; 8]>::try_from(local_peer_id.as_slice()),
    ) else {
        return false;
    };
    protocol::is_file_transfer_self_echo(&s, &l, is_rsr, ttl)
}

#[uniffi::export]
pub fn protocol_plan_incoming_file_delivery(
    recipient_id: Option<Vec<u8>>,
    local_peer_id: Vec<u8>,
    is_rsr: bool,
) -> Option<IncomingFileDeliveryPlan> {
    let local: [u8; 8] = local_peer_id.as_slice().try_into().ok()?;
    let rec_arr = match recipient_id {
        None => None,
        Some(v) => Some(<[u8; 8]>::try_from(v.as_slice()).ok()?),
    };
    protocol::plan_incoming_file_delivery(rec_arr.as_ref(), &local, is_rsr).map(|p| {
        IncomingFileDeliveryPlan {
            is_private_message: p.is_private_message,
            should_track_for_sync: p.should_track_for_sync,
        }
    })
}

// --- Mesh Peer Registry, Announce Trust Policy & Historical Peer Store ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AnnounceTrustDecision {
    Verified,
    RejectMissingSignature,
    RejectInvalidSignature,
    RejectNoiseKeyMismatch,
    RejectSigningKeyMismatch,
    RejectAuthenticatedSigningKeyMismatch,
}

impl From<protocol::AnnounceTrustDecision> for AnnounceTrustDecision {
    fn from(d: protocol::AnnounceTrustDecision) -> Self {
        match d {
            protocol::AnnounceTrustDecision::Verified => Self::Verified,
            protocol::AnnounceTrustDecision::RejectMissingSignature => Self::RejectMissingSignature,
            protocol::AnnounceTrustDecision::RejectInvalidSignature => Self::RejectInvalidSignature,
            protocol::AnnounceTrustDecision::RejectNoiseKeyMismatch => Self::RejectNoiseKeyMismatch,
            protocol::AnnounceTrustDecision::RejectSigningKeyMismatch => {
                Self::RejectSigningKeyMismatch
            }
            protocol::AnnounceTrustDecision::RejectAuthenticatedSigningKeyMismatch => {
                Self::RejectAuthenticatedSigningKeyMismatch
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct AnnounceResponsePlan {
    pub should_notify_peer_connected: bool,
    pub should_schedule_initial_sync: bool,
    pub should_send_announce_back: bool,
    pub should_schedule_afterglow: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MeshPeerRecord {
    pub peer_id: String,
    pub nickname: String,
    pub is_connected: bool,
    pub is_direct_connection: bool,
    pub noise_public_key: Option<Vec<u8>>,
    pub signing_public_key: Option<Vec<u8>>,
    pub is_verified_nickname: bool,
    pub last_seen_ms: u64,
    pub capabilities_raw: Option<u64>,
    pub has_verified_announcement: bool,
    pub verified_announcement_noise_public_key: Option<Vec<u8>>,
    pub bridge_geohash: Option<String>,
    pub verified_announcement_at_ms: u64,
    pub rssi: Option<i32>,
}

impl From<protocol::MeshPeerRecord> for MeshPeerRecord {
    fn from(r: protocol::MeshPeerRecord) -> Self {
        Self {
            peer_id: r.peer_id,
            nickname: r.nickname,
            is_connected: r.is_connected,
            is_direct_connection: r.is_direct_connection,
            noise_public_key: r.noise_public_key,
            signing_public_key: r.signing_public_key,
            is_verified_nickname: r.is_verified_nickname,
            last_seen_ms: r.last_seen_ms,
            capabilities_raw: r.capabilities_raw,
            has_verified_announcement: r.has_verified_announcement,
            verified_announcement_noise_public_key: r.verified_announcement_noise_public_key,
            bridge_geohash: r.bridge_geohash,
            verified_announcement_at_ms: r.verified_announcement_at_ms,
            rssi: r.rssi,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct PeerUpdateResult {
    pub is_new_verified_peer: bool,
    pub peer_list_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LegacyPeerUpdateResult {
    pub is_first_announce: bool,
    pub evicted_stale_peer_ids: Vec<String>,
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn protocol_evaluate_announce_trust(
    has_signature: bool,
    signature_valid: bool,
    existing_noise_key: Option<Vec<u8>>,
    announced_noise_key: Vec<u8>,
    existing_signing_key: Option<Vec<u8>>,
    authenticated_signing_key: Option<Vec<u8>>,
    announced_signing_key: Vec<u8>,
) -> AnnounceTrustDecision {
    protocol::evaluate_announce_trust(
        has_signature,
        signature_valid,
        existing_noise_key.as_deref(),
        &announced_noise_key,
        existing_signing_key.as_deref(),
        authenticated_signing_key.as_deref(),
        &announced_signing_key,
    )
    .into()
}

#[uniffi::export]
pub fn protocol_plan_announce_response(
    is_direct_announce: bool,
    is_new_peer: bool,
    is_reconnected_peer: bool,
    should_send_announce_back: bool,
) -> AnnounceResponsePlan {
    let p = protocol::plan_announce_response(
        is_direct_announce,
        is_new_peer,
        is_reconnected_peer,
        should_send_announce_back,
    );
    AnnounceResponsePlan {
        should_notify_peer_connected: p.should_notify_peer_connected,
        should_schedule_initial_sync: p.should_schedule_initial_sync,
        should_send_announce_back: p.should_send_announce_back,
        should_schedule_afterglow: p.should_schedule_afterglow,
    }
}

#[derive(uniffi::Object)]
pub struct MeshPeerRegistry {
    inner: Mutex<protocol::MeshPeerRegistry>,
}

#[uniffi::export]
impl MeshPeerRegistry {
    #[uniffi::constructor]
    pub fn new(stale_peer_timeout_ms: u64) -> Self {
        Self {
            inner: Mutex::new(protocol::MeshPeerRegistry::new(stale_peer_timeout_ms)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    pub fn is_peer_authenticated(&self, peer_id: String) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_peer_authenticated(&peer_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_announce_trust_for_peer(
        &self,
        peer_id: String,
        has_signature: bool,
        signature_valid: bool,
        announced_noise_key: Vec<u8>,
        announced_signing_key: Vec<u8>,
        now_ms: u64,
        mono_now_ms: u64,
    ) -> AnnounceTrustDecision {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evaluate_announce_trust_for_peer(
                &peer_id,
                has_signature,
                signature_valid,
                &announced_noise_key,
                &announced_signing_key,
                now_ms,
                mono_now_ms,
            )
            .into()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_peer_info(
        &self,
        peer_id: String,
        nickname: String,
        noise_public_key: Vec<u8>,
        signing_public_key: Vec<u8>,
        is_verified: bool,
        capabilities_raw: Option<u64>,
        has_verified_announcement: bool,
        verified_announcement_noise_public_key: Option<Vec<u8>>,
        bridge_geohash: Option<String>,
        verified_announcement_at_ms: u64,
        now_ms: u64,
    ) -> PeerUpdateResult {
        let res = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .update_peer_info(
                &peer_id,
                nickname,
                noise_public_key,
                signing_public_key,
                is_verified,
                capabilities_raw,
                has_verified_announcement,
                verified_announcement_noise_public_key,
                bridge_geohash,
                verified_announcement_at_ms,
                now_ms,
            );
        PeerUpdateResult {
            is_new_verified_peer: res.is_new_verified_peer,
            peer_list_changed: res.peer_list_changed,
        }
    }

    pub fn apply_authenticated_peer_state(
        &self,
        peer_id: String,
        authenticated_noise_public_key: Vec<u8>,
        authenticated_signing_public_key: Vec<u8>,
        authenticated_capabilities_raw: u64,
        now_ms: u64,
    ) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .apply_authenticated_peer_state(
                &peer_id,
                authenticated_noise_public_key,
                authenticated_signing_public_key,
                authenticated_capabilities_raw,
                now_ms,
            )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_historical_peer(
        &self,
        peer_id: String,
        nickname: String,
        noise_public_key: Vec<u8>,
        signing_public_key: Vec<u8>,
        announced_at_ms: u64,
        from_live_peer: bool,
        force_replace: bool,
        now_ms: u64,
        mono_now_ms: u64,
    ) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_historical_peer(
                &peer_id,
                nickname,
                noise_public_key,
                signing_public_key,
                announced_at_ms,
                from_live_peer,
                force_replace,
                now_ms,
                mono_now_ms,
            )
    }

    pub fn promote_historical_peer(&self, peer_id: String, mono_now_ms: u64) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .promote_historical_peer(&peer_id, mono_now_ms);
    }

    pub fn get_historical_peer(
        &self,
        peer_id: String,
        now_ms: u64,
        mono_now_ms: u64,
    ) -> Option<MeshPeerRecord> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_historical_peer(&peer_id, now_ms, mono_now_ms)
            .map(Into::into)
    }

    pub fn add_or_update_legacy_peer(
        &self,
        peer_id: String,
        nickname: String,
        now_ms: u64,
        mono_now_ms: u64,
    ) -> LegacyPeerUpdateResult {
        let res = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .add_or_update_legacy_peer(&peer_id, nickname, now_ms, mono_now_ms);
        LegacyPeerUpdateResult {
            is_first_announce: res.is_first_announce,
            evicted_stale_peer_ids: res.evicted_stale_peer_ids,
        }
    }

    pub fn remove_peer(
        &self,
        peer_id: String,
        now_ms: u64,
        mono_now_ms: u64,
    ) -> Option<MeshPeerRecord> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove_peer(&peer_id, now_ms, mono_now_ms)
            .map(Into::into)
    }

    pub fn cleanup_stale_peers(&self, now_ms: u64, mono_now_ms: u64) -> Vec<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cleanup_stale_peers(now_ms, mono_now_ms)
    }

    pub fn update_last_seen(&self, peer_id: String, now_ms: u64) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .update_last_seen(&peer_id, now_ms);
    }

    pub fn update_rssi(&self, peer_id: String, rssi: i32) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .update_rssi(&peer_id, rssi);
    }

    pub fn has_announced_to(&self, peer_id: String) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .has_announced_to(&peer_id)
    }

    pub fn mark_announced_to(&self, peer_id: String) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mark_announced_to(&peer_id);
    }

    pub fn get_peer(&self, peer_id: String) -> Option<MeshPeerRecord> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_peer(&peer_id)
            .map(Into::into)
    }

    pub fn active_peer_ids(&self) -> Vec<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_peer_ids()
    }

    pub fn all_peers(&self) -> Vec<MeshPeerRecord> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .all_peers()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn verified_peers(&self) -> Vec<MeshPeerRecord> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .verified_peers()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn advertised_bridge_geohash(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .advertised_bridge_geohash()
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

// ---------------------------------------------------------------------------
// Fail-Closed Gossip Archive Restore Validator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GossipArchivePeerKeysFfi {
    pub peer_id_hex: String,
    pub noise_public_key: Option<Vec<u8>>,
    pub signing_public_key: Option<Vec<u8>>,
}

impl From<GossipArchivePeerKeysFfi> for protocol::GossipArchivePeerKeys {
    fn from(k: GossipArchivePeerKeysFfi) -> Self {
        Self {
            peer_id_hex: k.peer_id_hex,
            noise_public_key: k.noise_public_key,
            signing_public_key: k.signing_public_key,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GossipArchiveAuthenticatedKeyFfi {
    pub noise_public_key: Vec<u8>,
    pub signing_public_key: Vec<u8>,
}

impl From<GossipArchiveAuthenticatedKeyFfi> for protocol::GossipArchiveAuthenticatedKey {
    fn from(k: GossipArchiveAuthenticatedKeyFfi) -> Self {
        Self {
            noise_public_key: k.noise_public_key,
            signing_public_key: k.signing_public_key,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GossipArchiveRestoreInputFfi {
    pub my_peer_id_hex: String,
    pub local_signing_public_key: Option<Vec<u8>>,
    pub messages: Vec<BitchatPacket>,
    pub announcements: Vec<BitchatPacket>,
    pub blocked_fingerprints: Vec<String>,
    pub live_peers: Vec<GossipArchivePeerKeysFfi>,
    pub historical_peers: Vec<GossipArchivePeerKeysFfi>,
    pub authenticated_signing_keys: Vec<GossipArchiveAuthenticatedKeyFfi>,
    pub now_ms: u64,
}

impl From<GossipArchiveRestoreInputFfi> for protocol::GossipArchiveRestoreInput {
    fn from(i: GossipArchiveRestoreInputFfi) -> Self {
        Self {
            my_peer_id_hex: i.my_peer_id_hex,
            local_signing_public_key: i.local_signing_public_key,
            messages: i.messages.into_iter().map(Into::into).collect(),
            announcements: i.announcements.into_iter().map(Into::into).collect(),
            blocked_fingerprints: i.blocked_fingerprints,
            live_peers: i.live_peers.into_iter().map(Into::into).collect(),
            historical_peers: i.historical_peers.into_iter().map(Into::into).collect(),
            authenticated_signing_keys: i
                .authenticated_signing_keys
                .into_iter()
                .map(Into::into)
                .collect(),
            now_ms: i.now_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RestoredPeerAnnouncementFfi {
    pub sender_id_hex: String,
    pub packet: BitchatPacket,
    pub announcement: AnnouncementPacket,
    pub matches_authenticated_signing_key: bool,
}

impl From<protocol::RestoredPeerAnnouncement> for RestoredPeerAnnouncementFfi {
    fn from(a: protocol::RestoredPeerAnnouncement) -> Self {
        Self {
            sender_id_hex: a.sender_id_hex,
            packet: a.packet.into(),
            announcement: a.announcement.into(),
            matches_authenticated_signing_key: a.matches_authenticated_signing_key,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GossipArchiveRestorePlanFfi {
    pub valid_messages: Vec<BitchatPacket>,
    pub valid_announcements: Vec<RestoredPeerAnnouncementFfi>,
}

impl From<protocol::GossipArchiveRestorePlan> for GossipArchiveRestorePlanFfi {
    fn from(p: protocol::GossipArchiveRestorePlan) -> Self {
        Self {
            valid_messages: p.valid_messages.into_iter().map(Into::into).collect(),
            valid_announcements: p.valid_announcements.into_iter().map(Into::into).collect(),
        }
    }
}

/// Validates a restored 6-hour public gossip archive fail-closed using pure-Rust Ed25519
/// verification over all acceptable signing preimages.
#[uniffi::export]
pub fn protocol_validate_restored_gossip_archive(
    input: GossipArchiveRestoreInputFfi,
) -> GossipArchiveRestorePlanFfi {
    let core_input: protocol::GossipArchiveRestoreInput = input.into();
    protocol::validate_restored_gossip_archive(&core_input, |signature, data, public_key| {
        bitchat_crypto::ed25519_verify(public_key, data, signature)
    })
    .into()
}
