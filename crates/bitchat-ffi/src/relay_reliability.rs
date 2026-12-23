use std::sync::Mutex;

use bitchat_nostr as nostr;

use crate::nostr::NostrEvent;
use crate::relay_admission::NostrFilterRecord;

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum RelayIsolationContextFfi {
    NostrDm,
    NostrFeed,
    NostrGeo { token: String },
    NostrCourier,
    NostrLegacy,
}

impl From<nostr::RelayIsolationContext> for RelayIsolationContextFfi {
    fn from(c: nostr::RelayIsolationContext) -> Self {
        match c {
            nostr::RelayIsolationContext::NostrDm => Self::NostrDm,
            nostr::RelayIsolationContext::NostrFeed => Self::NostrFeed,
            nostr::RelayIsolationContext::NostrGeo(token) => Self::NostrGeo { token },
            nostr::RelayIsolationContext::NostrCourier => Self::NostrCourier,
            nostr::RelayIsolationContext::NostrLegacy => Self::NostrLegacy,
        }
    }
}

impl From<RelayIsolationContextFfi> for nostr::RelayIsolationContext {
    fn from(c: RelayIsolationContextFfi) -> Self {
        match c {
            RelayIsolationContextFfi::NostrDm => Self::NostrDm,
            RelayIsolationContextFfi::NostrFeed => Self::NostrFeed,
            RelayIsolationContextFfi::NostrGeo { token } => Self::nostr_geo(&token),
            RelayIsolationContextFfi::NostrCourier => Self::NostrCourier,
            RelayIsolationContextFfi::NostrLegacy => Self::NostrLegacy,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RelayPoolKeyFfi {
    pub url: String,
    pub context: RelayIsolationContextFfi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RelayDisconnectErrorKindFfi {
    HostNotFound,
    BadServerResponse,
    Transient,
}

impl From<RelayDisconnectErrorKindFfi> for nostr::RelayDisconnectErrorKind {
    fn from(k: RelayDisconnectErrorKindFfi) -> Self {
        match k {
            RelayDisconnectErrorKindFfi::HostNotFound => Self::HostNotFound,
            RelayDisconnectErrorKindFfi::BadServerResponse => Self::BadServerResponse,
            RelayDisconnectErrorKindFfi::Transient => Self::Transient,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct RelayBackoffPolicyRecord {
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub backoff_multiplier: f64,
    pub max_reconnect_attempts: u32,
    pub jitter_ratio: f64,
    pub failure_cooldown_ms: u64,
}

impl From<RelayBackoffPolicyRecord> for nostr::RelayBackoffPolicy {
    fn from(p: RelayBackoffPolicyRecord) -> Self {
        Self {
            initial_backoff_ms: p.initial_backoff_ms,
            max_backoff_ms: p.max_backoff_ms,
            backoff_multiplier: p.backoff_multiplier,
            max_reconnect_attempts: p.max_reconnect_attempts,
            jitter_ratio: p.jitter_ratio,
            failure_cooldown_ms: p.failure_cooldown_ms,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct RelayBackoffIntervalRecord {
    pub base_ms: f64,
    pub jittered_ms: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TorWaveDecisionFfi {
    None,
    RotateCircuit,
    RotateCircuitAndRestartTor,
}

impl From<nostr::TorWaveDecision> for TorWaveDecisionFfi {
    fn from(d: nostr::TorWaveDecision) -> Self {
        match d {
            nostr::TorWaveDecision::None => Self::None,
            nostr::TorWaveDecision::RotateCircuit => Self::RotateCircuit,
            nostr::TorWaveDecision::RotateCircuitAndRestartTor => Self::RotateCircuitAndRestartTor,
        }
    }
}

#[uniffi::export]
pub fn nostr_normalize_isolation_geohash_token(raw: String) -> String {
    nostr::normalize_isolation_geohash_token(&raw)
}

#[uniffi::export]
pub fn nostr_relay_pool_pipeline_key(pool: RelayPoolKeyFfi) -> String {
    nostr::RelayPoolKey::new(pool.url, pool.context.into()).pipeline_key()
}

#[uniffi::export]
pub fn nostr_resolve_event_isolation_context(
    event: NostrEvent,
    explicit: Option<RelayIsolationContextFfi>,
) -> RelayIsolationContextFfi {
    let inner: nostr::NostrEvent = event.into();
    nostr::resolve_event_isolation_context(&inner, explicit.map(Into::into)).into()
}

#[uniffi::export]
pub fn nostr_resolve_filter_isolation_context(
    filter: NostrFilterRecord,
    explicit: Option<RelayIsolationContextFfi>,
) -> RelayIsolationContextFfi {
    let inner: nostr::NostrFilter = filter.into();
    nostr::resolve_filter_isolation_context(&inner, explicit.map(Into::into)).into()
}

#[uniffi::export]
pub fn nostr_filter_allowed_relays(
    urls: Vec<String>,
    default_relays: Vec<String>,
    allow_default_relays: bool,
    should_use_tor: bool,
) -> Vec<String> {
    nostr::filter_allowed_relays(&urls, &default_relays, allow_default_relays, should_use_tor)
}

#[uniffi::export]
pub fn nostr_relay_backoff_interval(
    policy: RelayBackoffPolicyRecord,
    attempt: i32,
    jitter_unit: f64,
) -> RelayBackoffIntervalRecord {
    let p: nostr::RelayBackoffPolicy = policy.into();
    let res = p.backoff_interval(attempt, jitter_unit);
    RelayBackoffIntervalRecord {
        base_ms: res.base_ms,
        jittered_ms: res.jittered_ms,
    }
}

#[uniffi::export]
pub fn nostr_relay_is_permanently_failed(
    policy: RelayBackoffPolicyRecord,
    reconnect_attempts: u32,
    last_error: Option<RelayDisconnectErrorKindFfi>,
    last_disconnected_at_ms: Option<u64>,
    now_ms: u64,
    via_tor: bool,
) -> bool {
    let p: nostr::RelayBackoffPolicy = policy.into();
    p.is_permanently_failed(
        reconnect_attempts,
        last_error.map(Into::into),
        last_disconnected_at_ms,
        now_ms,
        via_tor,
    )
}

#[uniffi::export]
pub fn nostr_effective_reconnect_delay_ms(
    attempt: i32,
    quarantine_cooldown_ms: u64,
    is_background: bool,
    has_healthy_alternative: bool,
) -> u64 {
    nostr::effective_reconnect_delay_ms(
        attempt,
        quarantine_cooldown_ms,
        is_background,
        has_healthy_alternative,
    )
}

#[uniffi::export]
pub fn nostr_stalled_tor_restart_cooldown_ms(consecutive_restarts: u32) -> u64 {
    nostr::stalled_tor_restart_cooldown_ms(consecutive_restarts)
}

// --- Stateful TorFailureWaveTracker ---

#[derive(Default, uniffi::Object)]
pub struct TorFailureWaveTracker {
    inner: Mutex<nostr::TorFailureWaveTracker>,
}

#[uniffi::export]
impl TorFailureWaveTracker {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn consecutive_stalled_restarts(&self) -> u32 {
        self.inner.lock().unwrap().consecutive_stalled_restarts()
    }

    pub fn failed_wave_count(&self) -> u32 {
        self.inner.lock().unwrap().failed_wave_count()
    }

    pub fn on_dm_pool_connected(&self) {
        self.inner.lock().unwrap().on_dm_pool_connected();
    }

    pub fn on_standing_dm_pool_failed(
        &self,
        pool_key: String,
        eligible_standing_count: u32,
        tor_ready: bool,
        tor_foreground: bool,
        now_ms: u64,
    ) -> TorWaveDecisionFfi {
        self.inner
            .lock()
            .unwrap()
            .on_standing_dm_pool_failed(
                &pool_key,
                eligible_standing_count as usize,
                tor_ready,
                tor_foreground,
                now_ms,
            )
            .into()
    }

    pub fn reset_for_recovery(&self) {
        self.inner.lock().unwrap().reset_for_recovery();
    }

    pub fn clear_all(&self) {
        self.inner.lock().unwrap().clear_all();
    }
}

// --- Stateful PublishConfirmationTracker ---

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PublishExpectResultFfi {
    pub token: u64,
    pub superseded_token: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PublishResolutionFfi {
    pub event_id: String,
    pub token: u64,
    pub accepted: bool,
}

impl From<nostr::PublishResolution> for PublishResolutionFfi {
    fn from(r: nostr::PublishResolution) -> Self {
        Self {
            event_id: r.event_id,
            token: r.token,
            accepted: r.accepted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PublishConnectFlushFfi {
    pub event_id: String,
    pub token: u64,
    pub already_confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PublishTimeoutResultFfi {
    pub event_id: String,
    pub token: u64,
    pub awaiting_relays: Vec<String>,
}

#[derive(Default, uniffi::Object)]
pub struct PublishConfirmationTracker {
    inner: Mutex<nostr::PublishConfirmationTracker>,
}

#[uniffi::export]
impl PublishConfirmationTracker {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn expect(
        &self,
        event_id: String,
        connected_relays: Vec<String>,
        connecting_relays: Vec<String>,
    ) -> Option<PublishExpectResultFfi> {
        self.inner
            .lock()
            .unwrap()
            .expect(&event_id, &connected_relays, &connecting_relays)
            .map(|r| PublishExpectResultFfi {
                token: r.token,
                superseded_token: r.superseded_token,
            })
    }

    pub fn on_relay_connected(&self, relay_key: String) -> Vec<PublishConnectFlushFfi> {
        self.inner
            .lock()
            .unwrap()
            .on_relay_connected(&relay_key)
            .into_iter()
            .map(|f| PublishConnectFlushFfi {
                event_id: f.event_id,
                token: f.token,
                already_confirmed: f.already_confirmed,
            })
            .collect()
    }

    pub fn on_write_finished(
        &self,
        event_id: String,
        relay_key: String,
        token: u64,
        succeeded: bool,
    ) -> Option<PublishResolutionFfi> {
        self.inner
            .lock()
            .unwrap()
            .on_write_finished(&event_id, &relay_key, token, succeeded)
            .map(Into::into)
    }

    pub fn on_answer(
        &self,
        event_id: String,
        relay_key: String,
        accepted: bool,
        socket_connected: bool,
    ) -> Option<PublishResolutionFfi> {
        self.inner
            .lock()
            .unwrap()
            .on_answer(&event_id, &relay_key, accepted, socket_connected)
            .map(Into::into)
    }

    pub fn on_relay_gone(&self, relay_key: String) -> Vec<PublishResolutionFfi> {
        self.inner
            .lock()
            .unwrap()
            .on_relay_gone(&relay_key)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn on_timeout(
        &self,
        event_id: String,
        expected_token: Option<u64>,
    ) -> Option<PublishTimeoutResultFfi> {
        self.inner
            .lock()
            .unwrap()
            .on_timeout(&event_id, expected_token)
            .map(|t| PublishTimeoutResultFfi {
                event_id: t.event_id,
                token: t.token,
                awaiting_relays: t.awaiting_relays,
            })
    }

    pub fn fail_all(&self) -> Vec<PublishResolutionFfi> {
        self.inner
            .lock()
            .unwrap()
            .fail_all()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn has_pending_for(&self, relay_key: String) -> bool {
        self.inner.lock().unwrap().has_pending_for(&relay_key)
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }
}

// --- Stateful RelayEoseRegistry ---

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RelayEoseTrackerSnapshot {
    pub awaiting_send: Vec<String>,
    pub awaiting_eose: Vec<String>,
    pub did_send: bool,
    pub received_eose: bool,
    pub grace_scheduled: bool,
    pub allows_grace: bool,
    pub keeps_targets_until_first_send: bool,
    pub has_sent_req: bool,
    pub epoch: u64,
    pub is_complete: bool,
}

impl From<nostr::RelayEoseTracker> for RelayEoseTrackerSnapshot {
    fn from(t: nostr::RelayEoseTracker) -> Self {
        let is_complete = t.is_complete();
        Self {
            awaiting_send: t.awaiting_send.into_iter().collect(),
            awaiting_eose: t.awaiting_eose.into_iter().collect(),
            did_send: t.did_send,
            received_eose: t.received_eose,
            grace_scheduled: t.grace_scheduled,
            allows_grace: t.allows_grace,
            keeps_targets_until_first_send: t.keeps_targets_until_first_send,
            has_sent_req: t.has_sent_req,
            epoch: t.epoch,
            is_complete,
        }
    }
}

#[derive(Default, uniffi::Object)]
pub struct RelayEoseRegistry {
    inner: Mutex<nostr::RelayEoseRegistry>,
}

#[uniffi::export]
impl RelayEoseRegistry {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &self,
        subscription_id: String,
        relay_keys: Vec<String>,
        epoch: u64,
        allows_grace: bool,
        keeps_targets_until_first_send: bool,
    ) -> RelayEoseTrackerSnapshot {
        self.inner
            .lock()
            .unwrap()
            .register(
                subscription_id,
                &relay_keys,
                epoch,
                allows_grace,
                keeps_targets_until_first_send,
            )
            .into()
    }

    pub fn get(&self, subscription_id: String) -> Option<RelayEoseTrackerSnapshot> {
        self.inner
            .lock()
            .unwrap()
            .get(&subscription_id)
            .map(Into::into)
    }

    pub fn remove(&self, subscription_id: String) -> Option<RelayEoseTrackerSnapshot> {
        self.inner
            .lock()
            .unwrap()
            .remove(&subscription_id)
            .map(Into::into)
    }

    pub fn mark_subscribed(&self, subscription_id: String, relay_key: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .mark_subscribed(&subscription_id, &relay_key)
    }

    pub fn mark_req_write_succeeded(&self, subscription_id: String) {
        self.inner
            .lock()
            .unwrap()
            .mark_req_write_succeeded(&subscription_id);
    }

    pub fn record_eose(
        &self,
        subscription_id: String,
        relay_key: String,
    ) -> Option<RelayEoseTrackerSnapshot> {
        self.inner
            .lock()
            .unwrap()
            .record_eose(&subscription_id, &relay_key)
            .map(Into::into)
    }

    pub fn consume_grace_schedule(&self, subscription_id: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .consume_grace_schedule(&subscription_id)
    }

    pub fn mark_send_failed(
        &self,
        subscription_id: String,
        relay_key: String,
    ) -> Option<RelayEoseTrackerSnapshot> {
        self.inner
            .lock()
            .unwrap()
            .mark_send_failed(&subscription_id, &relay_key)
            .map(Into::into)
    }

    pub fn drop_relay(&self, relay_key: String) -> Vec<String> {
        self.inner.lock().unwrap().drop_relay(&relay_key)
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }
}

// --- Stateful PendingEventQueue ---

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingEventDeliveryFfi {
    pub queue_id: u64,
    pub event: NostrEvent,
    pub encoded_message: Option<String>,
    pub live_location_token: Option<i64>,
    pub requires_location_authorization: bool,
    pub owner: Option<String>,
    pub enqueued_at_ms: u64,
    pub retry_count: u32,
}

impl From<nostr::PendingEventDelivery> for PendingEventDeliveryFfi {
    fn from(d: nostr::PendingEventDelivery) -> Self {
        Self {
            queue_id: d.queue_id,
            event: d.event.into(),
            encoded_message: d.encoded_message,
            live_location_token: d.live_location_token,
            requires_location_authorization: d.requires_location_authorization,
            owner: d.owner,
            enqueued_at_ms: d.enqueued_at_ms,
            retry_count: d.retry_count,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingEnqueueResultFfi {
    pub queue_id: Option<u64>,
    pub dropped_queue_ids: Vec<u64>,
    pub total_overflow_drops: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingRelayBatchFfi {
    pub deliveries: Vec<PendingEventDeliveryFfi>,
    pub expired_queue_ids: Vec<u64>,
}

#[derive(uniffi::Object)]
pub struct PendingEventQueue {
    inner: Mutex<nostr::PendingEventQueue>,
}

#[uniffi::export]
impl PendingEventQueue {
    #[uniffi::constructor]
    pub fn new(capacity: u32, max_retries: u32) -> Self {
        Self {
            inner: Mutex::new(nostr::PendingEventQueue::new(
                capacity as usize,
                max_retries,
            )),
        }
    }

    pub fn overflow_drop_count(&self) -> u64 {
        self.inner.lock().unwrap().overflow_drop_count()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &self,
        event: NostrEvent,
        relay_keys: Vec<String>,
        encoded_message: Option<String>,
        live_location_token: Option<i64>,
        requires_location_authorization: bool,
        owner: Option<String>,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> PendingEnqueueResultFfi {
        let res = self.inner.lock().unwrap().enqueue(
            event.into(),
            &relay_keys,
            encoded_message,
            live_location_token,
            requires_location_authorization,
            owner,
            now_ms,
            expires_at_ms,
        );
        PendingEnqueueResultFfi {
            queue_id: res.queue_id,
            dropped_queue_ids: res.dropped_queue_ids,
            total_overflow_drops: res.total_overflow_drops,
        }
    }

    pub fn pending_for_relay(&self, relay_key: String, now_ms: u64) -> PendingRelayBatchFfi {
        let (deliveries, expired_queue_ids) = self
            .inner
            .lock()
            .unwrap()
            .pending_for_relay(&relay_key, now_ms);
        PendingRelayBatchFfi {
            deliveries: deliveries.into_iter().map(Into::into).collect(),
            expired_queue_ids,
        }
    }

    pub fn has_pending_for(&self, relay_key: String, now_ms: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .has_pending_for(&relay_key, now_ms)
    }

    pub fn mark_delivered(&self, queue_id: u64, relay_key: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .mark_delivered(queue_id, &relay_key)
    }

    pub fn remove(&self, queue_id: u64) -> bool {
        self.inner.lock().unwrap().remove(queue_id)
    }

    pub fn remove_by_owner(&self, owner: String) -> Vec<u64> {
        self.inner.lock().unwrap().remove_by_owner(&owner)
    }

    pub fn remove_relay_for_owners(&self, relay_key: String, owners: Vec<String>) -> Vec<u64> {
        self.inner
            .lock()
            .unwrap()
            .remove_relay_for_owners(&relay_key, &owners)
    }

    pub fn remove_relay(&self, relay_key: String) -> Vec<u64> {
        self.inner.lock().unwrap().remove_relay(&relay_key)
    }

    pub fn remove_live_location_events(&self) -> Vec<u64> {
        self.inner.lock().unwrap().remove_live_location_events()
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }

    pub fn len(&self, now_ms: u64) -> u32 {
        self.inner.lock().unwrap().len(now_ms) as u32
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_in_flight_write(
        &self,
        event: NostrEvent,
        encoded_message: String,
        relay_key: String,
        connection_id: u64,
        requires_location_authorization: bool,
        enqueued_at_ms: u64,
        expires_at_ms: Option<u64>,
        retry_count: u32,
    ) -> u64 {
        self.inner.lock().unwrap().record_in_flight_write(
            event.into(),
            encoded_message,
            &relay_key,
            connection_id,
            requires_location_authorization,
            enqueued_at_ms,
            expires_at_ms,
            retry_count,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_in_flight_write(
        &self,
        event_id: String,
        relay_key: String,
        write_token: u64,
        succeeded: bool,
        pool_still_tracked: bool,
        location_authorized: bool,
        now_ms: u64,
    ) -> bool {
        self.inner.lock().unwrap().finish_in_flight_write(
            &event_id,
            &relay_key,
            write_token,
            succeeded,
            pool_still_tracked,
            location_authorized,
            now_ms,
        )
    }

    pub fn requeue_in_flight_for_connection(
        &self,
        relay_key: String,
        connection_id: u64,
        pool_still_tracked: bool,
        location_authorized: bool,
        now_ms: u64,
    ) -> u32 {
        self.inner.lock().unwrap().requeue_in_flight_for_connection(
            &relay_key,
            connection_id,
            pool_still_tracked,
            location_authorized,
            now_ms,
        ) as u32
    }

    pub fn resolve_fire_and_forget_ok(
        &self,
        event_id: String,
        relay_key: String,
        accepted: bool,
    ) -> Vec<u64> {
        self.inner
            .lock()
            .unwrap()
            .resolve_fire_and_forget_ok(&event_id, &relay_key, accepted)
    }

    pub fn has_in_flight_for(&self, relay_key: String) -> bool {
        self.inner.lock().unwrap().has_in_flight_for(&relay_key)
    }
}

// --- Stateful PendingGiftWrapTracker ---

#[derive(uniffi::Object)]
pub struct PendingGiftWrapTracker {
    inner: Mutex<nostr::PendingGiftWrapTracker>,
}

#[uniffi::export]
impl PendingGiftWrapTracker {
    #[uniffi::constructor]
    pub fn new(capacity: u32, refresh_on_duplicate: bool) -> Self {
        Self {
            inner: Mutex::new(nostr::PendingGiftWrapTracker::new(
                capacity as usize,
                refresh_on_duplicate,
            )),
        }
    }

    pub fn register(&self, event_id: String) {
        self.inner.lock().unwrap().register(&event_id);
    }

    pub fn remove(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().remove(&event_id)
    }

    pub fn contains(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().contains(&event_id)
    }

    pub fn len(&self) -> u32 {
        self.inner.lock().unwrap().len() as u32
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().is_empty()
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }
}
