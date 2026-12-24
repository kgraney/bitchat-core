//! UniFFI bindings for Mesh Bridge, Internet Gateway, and Carrier Relay engines.

use std::sync::Mutex;

use bitchat_protocol as protocol;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BridgeOutboundPolicy {
    Allowed,
    Denied,
}

impl From<protocol::BridgeOutboundPolicy> for BridgeOutboundPolicy {
    fn from(p: protocol::BridgeOutboundPolicy) -> Self {
        match p {
            protocol::BridgeOutboundPolicy::Allowed => Self::Allowed,
            protocol::BridgeOutboundPolicy::Denied => Self::Denied,
        }
    }
}

impl From<BridgeOutboundPolicy> for protocol::BridgeOutboundPolicy {
    fn from(p: BridgeOutboundPolicy) -> Self {
        match p {
            BridgeOutboundPolicy::Allowed => Self::Allowed,
            BridgeOutboundPolicy::Denied => Self::Denied,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct InboundBridgeMessage {
    pub message_id: String,
    pub radio_message_id_hint: Option<String>,
    pub sender_nickname: String,
    pub participant_nickname: Option<String>,
    pub sender_pubkey: String,
    pub content: String,
    pub timestamp_ms: i64,
}

impl From<protocol::InboundBridgeMessage> for InboundBridgeMessage {
    fn from(m: protocol::InboundBridgeMessage) -> Self {
        Self {
            message_id: m.message_id,
            radio_message_id_hint: m.radio_message_id_hint,
            sender_nickname: m.sender_nickname,
            participant_nickname: m.participant_nickname,
            sender_pubkey: m.sender_pubkey,
            content: m.content,
            timestamp_ms: m.timestamp_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum BridgeClassifiedEvent {
    Invalid,
    Presence,
    Message { message: InboundBridgeMessage },
}

impl From<BridgeClassifiedEvent> for protocol::BridgeClassifiedEvent {
    fn from(c: BridgeClassifiedEvent) -> Self {
        match c {
            BridgeClassifiedEvent::Invalid => Self::Invalid,
            BridgeClassifiedEvent::Presence => Self::Presence,
            BridgeClassifiedEvent::Message { message } => {
                Self::Message(protocol::InboundBridgeMessage {
                    message_id: message.message_id,
                    radio_message_id_hint: message.radio_message_id_hint,
                    sender_nickname: message.sender_nickname,
                    participant_nickname: message.participant_nickname,
                    sender_pubkey: message.sender_pubkey,
                    content: message.content,
                    timestamp_ms: message.timestamp_ms,
                })
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum BridgeRendezvousPreflight {
    Rejected,
    Verified {
        cell: String,
        classified: BridgeClassifiedEvent,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum BridgeRendezvousAdmission {
    Rejected,
    OwnEvent {
        cell: String,
    },
    Presence {
        cell: String,
        pubkey: String,
    },
    Message {
        cell: String,
        message: InboundBridgeMessage,
        radio_already_observed: bool,
    },
}

impl From<protocol::BridgeClassifiedEvent> for BridgeClassifiedEvent {
    fn from(c: protocol::BridgeClassifiedEvent) -> Self {
        match c {
            protocol::BridgeClassifiedEvent::Invalid => Self::Invalid,
            protocol::BridgeClassifiedEvent::Presence => Self::Presence,
            protocol::BridgeClassifiedEvent::Message(m) => Self::Message { message: m.into() },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CarrierRelayConfig {
    pub max_queued_uplinks: u32,
    pub max_queued_uplinks_per_depositor: u32,
    pub uplink_events_per_minute_per_depositor: u32,
    pub downlink_events_per_minute: u32,
    pub max_pending_downlinks: u32,
    pub max_event_age_ms: u64,
    pub max_tracked_event_ids: u32,
    pub signature_attempts_per_minute: u32,
}

impl From<CarrierRelayConfig> for protocol::CarrierRelayConfig {
    fn from(c: CarrierRelayConfig) -> Self {
        Self {
            max_queued_uplinks: c.max_queued_uplinks as usize,
            max_queued_uplinks_per_depositor: c.max_queued_uplinks_per_depositor as usize,
            uplink_events_per_minute_per_depositor: c.uplink_events_per_minute_per_depositor
                as usize,
            downlink_events_per_minute: c.downlink_events_per_minute as usize,
            max_pending_downlinks: c.max_pending_downlinks as usize,
            max_event_age_ms: c.max_event_age_ms,
            max_tracked_event_ids: c.max_tracked_event_ids as usize,
            signature_attempts_per_minute: c.signature_attempts_per_minute,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct QueuedUplinkItem {
    pub depositor: String,
    pub scope: String,
    pub event_id: String,
    pub created_at_secs: i64,
    pub event_json: String,
}

impl From<protocol::QueuedUplinkItem> for QueuedUplinkItem {
    fn from(q: protocol::QueuedUplinkItem) -> Self {
        Self {
            depositor: q.depositor,
            scope: q.scope,
            event_id: q.event_id,
            created_at_secs: q.created_at_secs,
            event_json: q.event_json,
        }
    }
}

impl From<QueuedUplinkItem> for protocol::QueuedUplinkItem {
    fn from(q: QueuedUplinkItem) -> Self {
        Self {
            depositor: q.depositor,
            scope: q.scope,
            event_id: q.event_id,
            created_at_secs: q.created_at_secs,
            event_json: q.event_json,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingDownlinkItem {
    pub scope: String,
    pub event_id: String,
    pub created_at_secs: i64,
    pub event_json: String,
    pub allow_published_event: bool,
    pub live_location_token: Option<i64>,
    pub radio_message_id_hint: Option<String>,
}

impl From<protocol::PendingDownlinkItem> for PendingDownlinkItem {
    fn from(p: protocol::PendingDownlinkItem) -> Self {
        Self {
            scope: p.scope,
            event_id: p.event_id,
            created_at_secs: p.created_at_secs,
            event_json: p.event_json,
            allow_published_event: p.allow_published_event,
            live_location_token: p.live_location_token,
            radio_message_id_hint: p.radio_message_id_hint,
        }
    }
}

impl From<PendingDownlinkItem> for protocol::PendingDownlinkItem {
    fn from(p: PendingDownlinkItem) -> Self {
        Self {
            scope: p.scope,
            event_id: p.event_id,
            created_at_secs: p.created_at_secs,
            event_json: p.event_json,
            allow_published_event: p.allow_published_event,
            live_location_token: p.live_location_token,
            radio_message_id_hint: p.radio_message_id_hint,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BridgedParticipant {
    pub pubkey: String,
    pub nickname: Option<String>,
    pub last_seen_ms: u64,
}

impl From<protocol::BridgedParticipant> for BridgedParticipant {
    fn from(p: protocol::BridgedParticipant) -> Self {
        Self {
            pubkey: p.pubkey,
            nickname: p.nickname,
            last_seen_ms: p.last_seen_ms,
        }
    }
}

// --- Pure policy functions ---

#[uniffi::export]
pub fn bridge_capture_outbound_policy(enabled: bool, nearby_only: bool) -> BridgeOutboundPolicy {
    protocol::BridgeOutboundPolicy::capture(enabled, nearby_only).into()
}

#[uniffi::export]
pub fn bridge_policy_permits_publication(
    policy_at_send: BridgeOutboundPolicy,
    current_policy: BridgeOutboundPolicy,
) -> bool {
    let at_send: protocol::BridgeOutboundPolicy = policy_at_send.into();
    let current: protocol::BridgeOutboundPolicy = current_policy.into();
    at_send.permits_publication(current)
}

#[uniffi::export]
pub fn bridge_canonicalize_geohash(raw: String, max_len: u32) -> Option<String> {
    protocol::canonicalize_geohash(&raw, max_len as usize)
}

#[uniffi::export]
pub fn bridge_canonicalize_cell(raw: String) -> Option<String> {
    protocol::canonicalize_bridge_cell(&raw)
}

#[uniffi::export]
pub fn carrier_is_event_fresh(created_at_secs: i64, now_ms: u64, max_age_ms: u64) -> bool {
    protocol::is_carrier_event_fresh(created_at_secs, now_ms, max_age_ms)
}

#[uniffi::export]
pub fn gateway_is_event_fresh(
    kind: u32,
    created_at_secs: i64,
    expiration_secs: Option<i64>,
    now_ms: u64,
    is_downlink: bool,
) -> bool {
    protocol::is_gateway_event_fresh(kind, created_at_secs, expiration_secs, now_ms, is_downlink)
}

#[uniffi::export]
pub fn gateway_validate_event_structure(
    kind: u32,
    content: String,
    tags: Vec<Vec<String>>,
    canonical_geohash: String,
    created_at_secs: i64,
    now_ms: u64,
    is_downlink: bool,
) -> bool {
    protocol::validate_gateway_event_structure(
        kind,
        &content,
        &tags,
        &canonical_geohash,
        created_at_secs,
        now_ms,
        is_downlink,
    )
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn bridge_classify_event(
    event_id: String,
    pubkey: String,
    kind: u32,
    created_at_secs: i64,
    content: String,
    tags: Vec<Vec<String>>,
    cell: String,
    now_ms: u64,
) -> BridgeClassifiedEvent {
    protocol::classify_bridge_event(
        &event_id,
        &pubkey,
        kind,
        created_at_secs,
        &content,
        &tags,
        &cell,
        now_ms,
    )
    .into()
}

// --- Stateful UniFFI Objects ---

#[derive(uniffi::Object)]
pub struct BoundedIdSet {
    inner: Mutex<protocol::BoundedIdSet>,
}

#[uniffi::export]
impl BoundedIdSet {
    #[uniffi::constructor]
    pub fn new(capacity: u32) -> Self {
        Self {
            inner: Mutex::new(protocol::BoundedIdSet::new(capacity as usize)),
        }
    }

    pub fn add(&self, id: String) -> bool {
        self.inner.lock().unwrap().add(id)
    }

    pub fn contains(&self, id: String) -> bool {
        self.inner.lock().unwrap().contains(&id)
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }

    pub fn size(&self) -> u32 {
        self.inner.lock().unwrap().len() as u32
    }
}

#[derive(uniffi::Object)]
pub struct BoundedRateTracker {
    inner: Mutex<protocol::BoundedRateTracker>,
}

#[uniffi::export]
impl BoundedRateTracker {
    #[uniffi::constructor]
    pub fn new(max_events_per_window: u32, window_ms: u64, max_tracked_keys: u32) -> Self {
        Self {
            inner: Mutex::new(protocol::BoundedRateTracker::new(
                max_events_per_window as usize,
                window_ms,
                max_tracked_keys as usize,
            )),
        }
    }

    pub fn allow(&self, key: String, now_ms: u64) -> bool {
        self.inner.lock().unwrap().allow(&key, now_ms)
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }

    pub fn tracked_key_count(&self) -> u32 {
        self.inner.lock().unwrap().tracked_key_count() as u32
    }
}

#[derive(uniffi::Object)]
pub struct TokenBucketLimiter {
    inner: Mutex<protocol::TokenBucketLimiter>,
}

#[uniffi::export]
impl TokenBucketLimiter {
    #[uniffi::constructor]
    pub fn new(capacity_per_minute: u32) -> Self {
        Self {
            inner: Mutex::new(protocol::TokenBucketLimiter::new(capacity_per_minute)),
        }
    }

    pub fn allow(&self, now_ms: u64) -> bool {
        self.inner.lock().unwrap().allow(now_ms)
    }

    pub fn reset(&self) {
        self.inner.lock().unwrap().reset();
    }
}

#[derive(uniffi::Object)]
pub struct CarrierRelayState {
    inner: Mutex<protocol::CarrierRelayState>,
}

#[uniffi::export]
impl CarrierRelayState {
    #[uniffi::constructor]
    pub fn new(config: CarrierRelayConfig) -> Self {
        Self {
            inner: Mutex::new(protocol::CarrierRelayState::new(config.into())),
        }
    }

    #[uniffi::constructor]
    pub fn bridge_default() -> Self {
        Self {
            inner: Mutex::new(protocol::CarrierRelayState::new(
                protocol::CarrierRelayConfig::bridge_default(),
            )),
        }
    }

    #[uniffi::constructor]
    pub fn gateway_default() -> Self {
        Self {
            inner: Mutex::new(protocol::CarrierRelayState::new(
                protocol::CarrierRelayConfig::gateway_default(),
            )),
        }
    }

    pub fn is_fresh(&self, created_at_secs: i64, now_ms: u64) -> bool {
        self.inner.lock().unwrap().is_fresh(created_at_secs, now_ms)
    }

    pub fn mark_mesh_broadcast(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().mark_mesh_broadcast(event_id)
    }

    pub fn has_mesh_broadcast(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().has_mesh_broadcast(&event_id)
    }

    pub fn mark_published(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().mark_published(event_id)
    }

    pub fn has_published(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().has_published(&event_id)
    }

    pub fn mark_rebroadcast(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().mark_rebroadcast(event_id)
    }

    pub fn has_rebroadcast(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().has_rebroadcast(&event_id)
    }

    pub fn mark_relayed_directed(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().mark_relayed_directed(event_id)
    }

    pub fn has_relayed_directed(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().has_relayed_directed(&event_id)
    }

    pub fn is_already_handled_for_uplink(&self, event_id: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .is_already_handled_for_uplink(&event_id)
    }

    pub fn is_already_handled_for_downlink(
        &self,
        event_id: String,
        allow_published_event: bool,
    ) -> bool {
        self.inner
            .lock()
            .unwrap()
            .is_already_handled_for_downlink(&event_id, allow_published_event)
    }

    pub fn is_already_relayed_or_known(&self, event_id: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .is_already_relayed_or_known(&event_id)
    }

    pub fn allow_uplink_deposit(&self, depositor: String, now_ms: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .allow_uplink_deposit(&depositor, now_ms)
    }

    pub fn allow_signature_attempt(&self, now_ms: u64) -> bool {
        self.inner.lock().unwrap().allow_signature_attempt(now_ms)
    }

    pub fn enqueue_uplink(&self, item: QueuedUplinkItem) -> bool {
        self.inner.lock().unwrap().enqueue_uplink(item.into())
    }

    pub fn take_queued_uplinks_for_drain(&self) -> Vec<QueuedUplinkItem> {
        self.inner
            .lock()
            .unwrap()
            .take_queued_uplinks_for_drain()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn queued_uplink_count(&self) -> u32 {
        self.inner.lock().unwrap().queued_uplink_count() as u32
    }

    pub fn enqueue_downlink(&self, item: PendingDownlinkItem) -> bool {
        self.inner.lock().unwrap().enqueue_downlink(item.into())
    }

    pub fn remove_pending_downlinks_by_radio_hint(&self, stable_message_id: String) {
        self.inner
            .lock()
            .unwrap()
            .remove_pending_downlinks_by_radio_hint(&stable_message_id);
    }

    pub fn pending_downlink_count(&self) -> u32 {
        self.inner.lock().unwrap().pending_downlink_count() as u32
    }

    pub fn pop_next_downlink(&self, now_ms: u64) -> Option<PendingDownlinkItem> {
        self.inner
            .lock()
            .unwrap()
            .pop_next_downlink(now_ms)
            .map(Into::into)
    }

    pub fn record_downlink_emitted(&self, event_id: String, now_ms: u64) {
        self.inner
            .lock()
            .unwrap()
            .record_downlink_emitted(event_id, now_ms);
    }

    pub fn next_downlink_drain_delay_ms(&self, now_ms: u64) -> Option<u64> {
        self.inner
            .lock()
            .unwrap()
            .next_downlink_drain_delay_ms(now_ms)
    }

    pub fn clear_pending_downlinks(&self) {
        self.inner.lock().unwrap().clear_pending_downlinks();
    }

    pub fn clear_queues_and_rate_state(&self) {
        self.inner.lock().unwrap().clear_queues_and_rate_state();
    }

    pub fn reset_all(&self) {
        self.inner.lock().unwrap().reset_all();
    }
}

#[derive(uniffi::Object)]
pub struct BridgeTimelineTracker {
    inner: Mutex<protocol::BridgeTimelineTracker>,
}

#[uniffi::export]
impl BridgeTimelineTracker {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(protocol::BridgeTimelineTracker::new()),
        }
    }

    pub fn mark_received_event(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().mark_received_event(event_id)
    }

    pub fn mark_injected_event(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().mark_injected_event(event_id)
    }

    pub fn has_observed_radio_message(&self, stable_message_id: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .has_observed_radio_message(&stable_message_id)
    }

    pub fn allow_inbound(&self, signer_pubkey: String, now_ms: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .allow_inbound(&signer_pubkey, now_ms)
    }

    pub fn record_radio_alias(&self, event_id: String, radio_message_id: String) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .record_radio_alias(event_id, radio_message_id)
    }

    pub fn evict_radio_aliases(&self, dead_event_ids: Vec<String>) {
        self.inner
            .lock()
            .unwrap()
            .evict_radio_aliases(&dead_event_ids);
    }

    pub fn on_authenticated_radio_message(&self, stable_message_id: String) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .on_authenticated_radio_message(stable_message_id)
    }

    pub fn record_participant(&self, pubkey: String, nickname: Option<String>, now_ms: u64) {
        self.inner
            .lock()
            .unwrap()
            .record_participant(pubkey, nickname, now_ms);
    }

    pub fn prune_participants(&self, now_ms: u64) -> bool {
        self.inner.lock().unwrap().prune_participants(now_ms)
    }

    pub fn remove_participant(&self, pubkey_hex: String) -> bool {
        self.inner.lock().unwrap().remove_participant(&pubkey_hex)
    }

    pub fn sorted_participants(&self) -> Vec<BridgedParticipant> {
        self.inner
            .lock()
            .unwrap()
            .sorted_participants()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn next_participant_prune_delay_ms(&self, now_ms: u64) -> Option<u64> {
        self.inner
            .lock()
            .unwrap()
            .next_participant_prune_delay_ms(now_ms)
    }

    pub fn clear_on_disable(&self) {
        self.inner.lock().unwrap().clear_on_disable();
    }

    pub fn reset_all(&self) {
        self.inner.lock().unwrap().reset_all();
    }
}

impl Default for BridgeTimelineTracker {
    fn default() -> Self {
        Self::new()
    }
}

// --- Full Gateway & Bridge Session State Machines (with Rust BIP-340 Schnorr verification) ---

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DownlinkDrainBatch {
    pub ready: Vec<PendingDownlinkItem>,
    pub next_retry_delay_ms: Option<u64>,
}

impl From<protocol::DownlinkDrainBatch> for DownlinkDrainBatch {
    fn from(b: protocol::DownlinkDrainBatch) -> Self {
        Self {
            ready: b.ready.into_iter().map(Into::into).collect(),
            next_retry_delay_ms: b.next_retry_delay_ms,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct GatewayCounters {
    pub uplinks_sent: u64,
    pub uplinks_accepted: u64,
    pub downlinks_sent: u64,
    pub downlinks_received: u64,
}

impl From<protocol::GatewayCounters> for GatewayCounters {
    fn from(c: protocol::GatewayCounters) -> Self {
        Self {
            uplinks_sent: c.uplinks_sent,
            uplinks_accepted: c.uplinks_accepted,
            downlinks_sent: c.downlinks_sent,
            downlinks_received: c.downlinks_received,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum GatewayCarrierOutcome {
    Rejected,
    AcceptedUplink {
        geohash: String,
        event_id: String,
        event_json: String,
        is_place_feed: bool,
        should_publish_now: bool,
        queued_for_later: bool,
        offline_island_fanout_enqueued: bool,
    },
    DeliverDownlink {
        geohash: String,
        event_id: String,
        event_json: String,
        is_place_feed: bool,
        should_inject: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct BridgeCounters {
    pub uplinks_sent: u64,
    pub uplinks_accepted: u64,
    pub downlinks_sent: u64,
    pub downlinks_received: u64,
    pub rendezvous_injected: u64,
}

impl From<protocol::BridgeCounters> for BridgeCounters {
    fn from(c: protocol::BridgeCounters) -> Self {
        Self {
            uplinks_sent: c.uplinks_sent,
            uplinks_accepted: c.uplinks_accepted,
            downlinks_sent: c.downlinks_sent,
            downlinks_received: c.downlinks_received,
            rendezvous_injected: c.rendezvous_injected,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum BridgeCarrierOutcome {
    Rejected,
    AcceptedUplink {
        cell: String,
        event_id: String,
        event_json: String,
        classified: BridgeClassifiedEvent,
        should_publish_now: bool,
        queued_for_later: bool,
    },
    DeliverDownlink {
        cell: String,
        event_id: String,
        event_json: String,
        classified: BridgeClassifiedEvent,
        should_inject_message: bool,
    },
}

#[derive(uniffi::Object)]
pub struct GatewaySession {
    inner: Mutex<protocol::GatewaySessionState>,
}

#[uniffi::export]
impl GatewaySession {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(protocol::GatewaySessionState::new()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.lock().unwrap().is_enabled()
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.inner.lock().unwrap().set_enabled(enabled);
    }

    pub fn counters(&self) -> GatewayCounters {
        self.inner.lock().unwrap().counters().into()
    }

    pub fn queued_uplink_count(&self) -> u32 {
        self.inner.lock().unwrap().queued_uplink_count() as u32
    }

    pub fn pending_downlink_count(&self) -> u32 {
        self.inner.lock().unwrap().pending_downlink_count() as u32
    }

    pub fn wipe(&self) {
        self.inner.lock().unwrap().wipe();
    }

    /// Decodes a `NostrCarrierPacket`, parses its embedded `NostrEvent` JSON, verifies BIP-340
    /// Schnorr strictly BEFORE charging depositor quotas, and applies Gateway uplink/downlink
    /// policy (including offline-island `FROM_GATEWAY` fanout and NIP-09 kind-5 support).
    pub fn admit_mesh_carrier_bytes(
        &self,
        carrier_bytes: Vec<u8>,
        from_peer_id: String,
        directed_to_us: bool,
        relays_connected: bool,
        now_ms: u64,
    ) -> GatewayCarrierOutcome {
        let Ok(carrier) = bitchat_wire::NostrCarrierPacket::decode(&carrier_bytes) else {
            return GatewayCarrierOutcome::Rejected;
        };
        let Ok(event_json) = String::from_utf8(carrier.event_json) else {
            return GatewayCarrierOutcome::Rejected;
        };
        let Ok(event) = bitchat_nostr::NostrEvent::from_json(&event_json) else {
            return GatewayCarrierOutcome::Rejected;
        };
        let effective_content = if event.kind == 7 {
            let Some(target) = bitchat_nostr::parse_reaction_target(&event) else {
                return GatewayCarrierOutcome::Rejected;
            };
            target.emoji
        } else {
            event.content.clone()
        };
        let event_id = event.id.clone();
        let outcome = self.inner.lock().unwrap().admit_mesh_carrier(
            carrier.direction,
            &carrier.geohash,
            &event.id,
            event.kind,
            event.created_at,
            &effective_content,
            &event.tags,
            &event_json,
            &from_peer_id,
            directed_to_us,
            relays_connected,
            now_ms,
            || event.verify_signature(),
        );
        match outcome {
            protocol::GatewayCarrierOutcome::Rejected => GatewayCarrierOutcome::Rejected,
            protocol::GatewayCarrierOutcome::AcceptedUplink {
                geohash,
                is_place_feed,
                should_publish_now,
                queued_for_later,
                offline_island_fanout_enqueued,
            } => GatewayCarrierOutcome::AcceptedUplink {
                geohash,
                event_id,
                event_json,
                is_place_feed,
                should_publish_now,
                queued_for_later,
                offline_island_fanout_enqueued,
            },
            protocol::GatewayCarrierOutcome::DeliverDownlink {
                geohash,
                is_place_feed,
                should_inject,
            } => GatewayCarrierOutcome::DeliverDownlink {
                geohash,
                event_id,
                event_json,
                is_place_feed,
                should_inject,
            },
        }
    }

    /// Verified-first directed relay gate for `TO_GATEWAY` carriers addressed to another peer.
    pub fn verify_directed_carrier_bytes_for_relay(
        &self,
        carrier_bytes: Vec<u8>,
        now_ms: u64,
    ) -> bool {
        let Ok(carrier) = bitchat_wire::NostrCarrierPacket::decode(&carrier_bytes) else {
            return false;
        };
        let Ok(event_json) = String::from_utf8(carrier.event_json) else {
            return false;
        };
        let Ok(event) = bitchat_nostr::NostrEvent::from_json(&event_json) else {
            return false;
        };
        let effective_content = if event.kind == 7 {
            let Some(target) = bitchat_nostr::parse_reaction_target(&event) else {
                return false;
            };
            target.emoji
        } else {
            event.content.clone()
        };
        self.inner
            .lock()
            .unwrap()
            .verify_directed_carrier_for_relay(
                carrier.direction,
                &carrier.geohash,
                &event.id,
                event.kind,
                event.created_at,
                &effective_content,
                &event.tags,
                now_ms,
                || event.verify_signature(),
            )
    }

    pub fn record_uplink_publish_result(
        &self,
        depositor: String,
        scope: String,
        event_id: String,
        created_at_secs: i64,
        event_json: String,
        published: bool,
    ) {
        self.inner.lock().unwrap().record_uplink_publish_result(
            depositor,
            scope,
            event_id,
            created_at_secs,
            event_json,
            published,
        );
    }

    pub fn enqueue_relay_downlink_json(
        &self,
        geohash: String,
        event_json: String,
        signature_already_verified: bool,
        live_location_token: Option<i64>,
        now_ms: u64,
    ) -> bool {
        let Ok(event) = bitchat_nostr::NostrEvent::from_json(&event_json) else {
            return false;
        };
        let effective_content = if event.kind == 7 {
            let Some(target) = bitchat_nostr::parse_reaction_target(&event) else {
                return false;
            };
            target.emoji
        } else {
            event.content.clone()
        };
        self.inner.lock().unwrap().enqueue_relay_downlink(
            &geohash,
            &event.id,
            event.kind,
            event.created_at,
            &effective_content,
            &event.tags,
            &event_json,
            live_location_token,
            now_ms,
            || signature_already_verified || event.verify_signature(),
        )
    }

    pub fn drain_due_downlinks(&self, now_ms: u64) -> DownlinkDrainBatch {
        self.inner
            .lock()
            .unwrap()
            .drain_due_downlinks(now_ms)
            .into()
    }

    pub fn pop_next_downlink(&self, now_ms: u64) -> Option<PendingDownlinkItem> {
        self.inner
            .lock()
            .unwrap()
            .pop_next_downlink(now_ms)
            .map(Into::into)
    }

    pub fn next_downlink_drain_delay_ms(&self, now_ms: u64) -> Option<u64> {
        self.inner
            .lock()
            .unwrap()
            .next_downlink_drain_delay_ms(now_ms)
    }

    pub fn mark_downlink_emitted(&self, event_id: String, now_ms: u64) {
        self.inner
            .lock()
            .unwrap()
            .mark_downlink_emitted(event_id, now_ms);
    }

    pub fn mark_published(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().mark_published(event_id)
    }

    pub fn drain_queued_uplinks(&self, now_ms: u64) -> Vec<QueuedUplinkItem> {
        self.inner
            .lock()
            .unwrap()
            .drain_queued_uplinks(now_ms)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn mark_uplink_sent(&self, event_id: String) {
        self.inner.lock().unwrap().mark_uplink_sent(event_id);
    }

    pub fn has_seen_outbound_event(&self, event_id: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .has_seen_outbound_event(&event_id)
    }
}

impl Default for GatewaySession {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(uniffi::Object)]
pub struct BridgeSession {
    inner: Mutex<protocol::BridgeSessionState>,
}

#[uniffi::export]
impl BridgeSession {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(protocol::BridgeSessionState::new()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.lock().unwrap().is_enabled()
    }

    pub fn is_nearby_only(&self) -> bool {
        self.inner.lock().unwrap().is_nearby_only()
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.inner.lock().unwrap().set_enabled(enabled);
    }

    pub fn set_nearby_only(&self, nearby_only: bool) {
        self.inner.lock().unwrap().set_nearby_only(nearby_only);
    }

    pub fn counters(&self) -> BridgeCounters {
        self.inner.lock().unwrap().counters().into()
    }

    pub fn queued_uplink_count(&self) -> u32 {
        self.inner.lock().unwrap().queued_uplink_count() as u32
    }

    pub fn pending_downlink_count(&self) -> u32 {
        self.inner.lock().unwrap().pending_downlink_count() as u32
    }

    pub fn wipe(&self) {
        self.inner.lock().unwrap().wipe();
    }

    /// Decodes a `NostrCarrierPacket`, parses its `NostrEvent` JSON, verifies BIP-340 Schnorr
    /// strictly BEFORE charging depositor quotas, and applies Bridge uplink/downlink admission.
    ///
    /// `should_inject_message` does NOT account for a radio copy that is already present, so the
    /// host can count the downlink first. Before adding a timeline row, the host must check
    /// `has_observed_radio_message` for the message's `radio_message_id_hint`.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_mesh_carrier_bytes(
        &self,
        carrier_bytes: Vec<u8>,
        from_peer_id: String,
        directed_to_us: bool,
        relays_connected: bool,
        sender_is_blocked: bool,
        now_ms: u64,
    ) -> BridgeCarrierOutcome {
        let Ok(carrier) = bitchat_wire::NostrCarrierPacket::decode(&carrier_bytes) else {
            return BridgeCarrierOutcome::Rejected;
        };
        let Ok(event_json) = String::from_utf8(carrier.event_json) else {
            return BridgeCarrierOutcome::Rejected;
        };
        let Ok(event) = bitchat_nostr::NostrEvent::from_json(&event_json) else {
            return BridgeCarrierOutcome::Rejected;
        };
        let event_id = event.id.clone();
        let outcome = self.inner.lock().unwrap().admit_mesh_carrier(
            carrier.direction,
            &carrier.geohash,
            &event.id,
            &event.pubkey,
            event.kind,
            event.created_at,
            &event.content,
            &event.tags,
            &event_json,
            &from_peer_id,
            directed_to_us,
            relays_connected,
            sender_is_blocked,
            now_ms,
            || event.verify_signature(),
        );
        match outcome {
            protocol::BridgeCarrierOutcome::Rejected => BridgeCarrierOutcome::Rejected,
            protocol::BridgeCarrierOutcome::AcceptedUplink {
                cell,
                classified,
                should_publish_now,
                queued_for_later,
            } => BridgeCarrierOutcome::AcceptedUplink {
                cell,
                event_id,
                event_json,
                classified: classified.into(),
                should_publish_now,
                queued_for_later,
            },
            protocol::BridgeCarrierOutcome::DeliverDownlink {
                cell,
                classified,
                should_inject_message,
            } => BridgeCarrierOutcome::DeliverDownlink {
                cell,
                event_id,
                event_json,
                classified: classified.into(),
                should_inject_message,
            },
        }
    }

    pub fn verify_directed_carrier_bytes_for_relay(
        &self,
        carrier_bytes: Vec<u8>,
        now_ms: u64,
    ) -> bool {
        let Ok(carrier) = bitchat_wire::NostrCarrierPacket::decode(&carrier_bytes) else {
            return false;
        };
        let Ok(event_json) = String::from_utf8(carrier.event_json) else {
            return false;
        };
        let Ok(event) = bitchat_nostr::NostrEvent::from_json(&event_json) else {
            return false;
        };
        self.inner
            .lock()
            .unwrap()
            .verify_directed_carrier_for_relay(
                carrier.direction,
                &carrier.geohash,
                &event.id,
                &event.pubkey,
                event.kind,
                event.created_at,
                &event.content,
                &event.tags,
                now_ms,
                || event.verify_signature(),
            )
    }

    pub fn on_authenticated_radio_message(&self, stable_message_id: String) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .on_authenticated_radio_message(stable_message_id)
    }

    pub fn clear_pending_downlinks(&self) {
        self.inner.lock().unwrap().clear_pending_downlinks();
    }

    pub fn mark_published(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().mark_published(event_id)
    }

    pub fn has_published(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().has_published(&event_id)
    }

    pub fn mark_uplink_sent(&self, event_id: String) {
        self.inner.lock().unwrap().mark_uplink_sent(event_id);
    }

    pub fn mark_injected_event(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().mark_injected_event(event_id)
    }

    pub fn mark_received_event(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().mark_received_event(event_id)
    }

    pub fn allow_inbound(&self, signer_pubkey: String, now_ms: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .allow_inbound(&signer_pubkey, now_ms)
    }

    pub fn allow_signature_attempt(&self, now_ms: u64) -> bool {
        self.inner.lock().unwrap().allow_signature_attempt(now_ms)
    }

    pub fn has_observed_radio_message(&self, stable_message_id: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .has_observed_radio_message(&stable_message_id)
    }

    pub fn record_radio_alias(&self, event_id: String, radio_message_id: String) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .record_radio_alias(event_id, radio_message_id)
    }

    pub fn evict_radio_aliases(&self, dead_event_ids: Vec<String>) {
        self.inner
            .lock()
            .unwrap()
            .evict_radio_aliases(&dead_event_ids);
    }

    pub fn record_participant(&self, pubkey: String, nickname: Option<String>, now_ms: u64) {
        self.inner
            .lock()
            .unwrap()
            .record_participant(pubkey, nickname, now_ms);
    }

    pub fn next_participant_prune_delay_ms(&self, now_ms: u64) -> Option<u64> {
        self.inner
            .lock()
            .unwrap()
            .next_participant_prune_delay_ms(now_ms)
    }

    pub fn increment_rendezvous_injected(&self) {
        self.inner.lock().unwrap().increment_rendezvous_injected();
    }

    pub fn increment_downlinks_received(&self) {
        self.inner.lock().unwrap().increment_downlinks_received();
    }

    pub fn enqueue_downlink(&self, item: PendingDownlinkItem) -> bool {
        self.inner.lock().unwrap().enqueue_downlink(item.into())
    }

    pub fn pop_next_downlink(&self, now_ms: u64) -> Option<PendingDownlinkItem> {
        self.inner
            .lock()
            .unwrap()
            .pop_next_downlink(now_ms)
            .map(Into::into)
    }

    pub fn next_downlink_drain_delay_ms(&self, now_ms: u64) -> Option<u64> {
        self.inner
            .lock()
            .unwrap()
            .next_downlink_drain_delay_ms(now_ms)
    }

    pub fn remove_pending_downlinks_by_radio_hint(&self, stable_message_id: String) {
        self.inner
            .lock()
            .unwrap()
            .remove_pending_downlinks_by_radio_hint(&stable_message_id);
    }

    pub fn record_uplink_publish_result(
        &self,
        depositor: String,
        scope: String,
        event_id: String,
        created_at_secs: i64,
        event_json: String,
        published: bool,
    ) {
        self.inner.lock().unwrap().record_uplink_publish_result(
            depositor,
            scope,
            event_id,
            created_at_secs,
            event_json,
            published,
        );
    }

    pub fn drain_due_downlinks(&self, now_ms: u64) -> DownlinkDrainBatch {
        self.inner
            .lock()
            .unwrap()
            .drain_due_downlinks(now_ms)
            .into()
    }

    pub fn mark_downlink_emitted(&self, event_id: String, now_ms: u64) {
        self.inner
            .lock()
            .unwrap()
            .mark_downlink_emitted(event_id, now_ms);
    }

    pub fn drain_queued_uplinks(&self, now_ms: u64) -> Vec<QueuedUplinkItem> {
        self.inner
            .lock()
            .unwrap()
            .drain_queued_uplinks(now_ms)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn sorted_participants(&self) -> Vec<BridgedParticipant> {
        self.inner
            .lock()
            .unwrap()
            .sorted_participants()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn prune_participants(&self, now_ms: u64) -> bool {
        self.inner.lock().unwrap().prune_participants(now_ms)
    }

    pub fn remove_participant(&self, pubkey_hex: String) -> bool {
        self.inner.lock().unwrap().remove_participant(&pubkey_hex)
    }

    /// Phase 1 of `#r` rendezvous relay admission: validates cell subscription, loop dedup,
    /// structural/freshness classification, signature rate bucket, and BIP-340 Schnorr signature
    /// strictly BEFORE the host performs bridge identity derivation or blocklist lookups.
    pub fn verify_rendezvous_event(
        &self,
        event: crate::nostr::NostrEvent,
        subscribed_cells: Vec<String>,
        now_ms: u64,
        already_verified: bool,
    ) -> BridgeRendezvousPreflight {
        let core_event: bitchat_nostr::NostrEvent = event.into();
        match self.inner.lock().unwrap().verify_rendezvous_event(
            &core_event.id,
            &core_event.pubkey,
            core_event.kind,
            core_event.created_at,
            &core_event.content,
            &core_event.tags,
            &subscribed_cells,
            now_ms,
            already_verified,
            || core_event.verify_signature(),
        ) {
            protocol::BridgeRendezvousPreflight::Rejected => BridgeRendezvousPreflight::Rejected,
            protocol::BridgeRendezvousPreflight::Verified { cell, classified } => {
                BridgeRendezvousPreflight::Verified {
                    cell,
                    classified: classified.into(),
                }
            }
        }
    }

    /// Phase 2 of `#r` rendezvous relay admission after [`Self::verify_rendezvous_event`] succeeded.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_verified_rendezvous_event(
        &self,
        event_id: String,
        pubkey: String,
        cell: String,
        classified: BridgeClassifiedEvent,
        is_own_event: bool,
        is_sender_blocked: bool,
        now_ms: u64,
    ) -> BridgeRendezvousAdmission {
        match self.inner.lock().unwrap().admit_verified_rendezvous_event(
            &event_id,
            &pubkey,
            cell,
            classified.into(),
            is_own_event,
            is_sender_blocked,
            now_ms,
        ) {
            protocol::BridgeRendezvousAdmission::Rejected => BridgeRendezvousAdmission::Rejected,
            protocol::BridgeRendezvousAdmission::OwnEvent { cell } => {
                BridgeRendezvousAdmission::OwnEvent { cell }
            }
            protocol::BridgeRendezvousAdmission::Presence { cell, pubkey } => {
                BridgeRendezvousAdmission::Presence { cell, pubkey }
            }
            protocol::BridgeRendezvousAdmission::Message {
                cell,
                message,
                radio_already_observed,
            } => BridgeRendezvousAdmission::Message {
                cell,
                message: message.into(),
                radio_already_observed,
            },
        }
    }
}

impl Default for BridgeSession {
    fn default() -> Self {
        Self::new()
    }
}
