pub mod error;
pub mod graph;
pub mod relay;
pub mod router;
pub mod sync_engine;

#[cfg(kani)]
mod kani_proofs;

pub use error::ProtocolError;
pub use graph::{
    GraphEdge, GraphNode, GraphSnapshot, MeshTopologyGraph, PeerIdBytes,
    DEFAULT_MAX_INTERMEDIATE_HOPS, DEFAULT_ROUTE_FAILURE_COOLDOWN_MS,
    DEFAULT_TOPOLOGY_ENTRY_TTL_MS, MAX_NEIGHBORS_PER_PEER,
};
pub use relay::{
    adaptive_relay_probability, is_addressed_to_peer, is_timestamp_within_standard_skew,
    DropReason, PacketDeduplicator, RelayDecision, RelayEngine, DEFAULT_DEDUP_CAPACITY,
    DEFAULT_DEDUP_TTL_MS, STANDARD_TIMESTAMP_SKEW_MS,
};
pub use router::{
    select_receipt_transport, transport_can_carry_content, DeliveryState, FailureReason,
    MessageRouter, PeerReachability, RouterCommand, TransportKind, DEFAULT_FAILOVER_DELAY_MS,
    DEFAULT_MAX_COURIERS_PER_MESSAGE, DEFAULT_MAX_SEND_ATTEMPTS, DEFAULT_MESSAGE_TTL_MS,
};
pub use sync_engine::{
    is_gossip_syncable_type, GossipSyncEngine, RequestSyncTracker, RsrValidation, SyncConfig,
    RSR_ACTIVITY_WINDOW_MS, RSR_BROADCAST_WINDOW_MS, RSR_MAX_RESPONSE_LIFETIME_MS,
    SYNC_RESPONSE_MAX_PER_WINDOW, SYNC_RESPONSE_RATE_WINDOW_MS,
};
