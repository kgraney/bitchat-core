//! Sans-I/O policy engines for Mesh Bridge (`TO_BRIDGE=0x03`, `FROM_BRIDGE=0x04`)
//! and Internet Gateway (`TO_GATEWAY=0x01`, `FROM_GATEWAY=0x02`) carrier relaying.
//!
//! Shared across Android (`CarrierRelayEngine.kt`, `BridgeEngine.kt`, `GatewayEngine.kt`,
//! `BridgeModels.kt`) and iOS (`CarrierRelayEngine.swift`, `BridgeService.swift`,
//! `GatewayService.swift`).
//!
//! Formally verified by `formal/tla/CarrierBridgeSafety.tla` and Kani harnesses in
//! `crates/bitchat-protocol/src/kani_proofs.rs`.

use std::collections::{HashMap, HashSet, VecDeque};

use bitchat_wire::mesh_message_stable_id;

/// Maximum geohash length accepted in `NostrCarrierPacket`.
pub const CARRIER_MAX_GEOHASH_LEN: usize = 12;
/// Precision of a Mesh Bridge rendezvous cell (~1.2 km neighborhood).
pub const BRIDGE_CELL_PRECISION: usize = 6;
/// Standard freshness window for ephemeral geohash/bridge events and all uplinks (15 min).
pub const CARRIER_MAX_EVENT_AGE_MS: u64 = 15 * 60 * 1_000;
/// Past-age freshness window for persistent Place Feed downlinks over Gateway (24 h).
pub const GATEWAY_PLACE_FEED_MAX_DOWNLINK_AGE_MS: u64 = 24 * 60 * 60 * 1_000;
/// Maximum UTF-8 bytes of a bridged `#mesh` message body.
pub const BRIDGE_MAX_CONTENT_BYTES: usize = 16_000;
/// Maximum Unicode scalar / char count of a Place Feed `kind 1` note carried over Gateway.
pub const GATEWAY_PLACE_FEED_MAX_CONTENT_CHARS: usize = 16_000;
/// Default sliding window for rate limiters (60 s).
pub const RATE_WINDOW_MS: u64 = 60_000;
/// Default bridged participant freshness window (10 min).
pub const BRIDGE_PARTICIPANT_FRESHNESS_MS: u64 = 10 * 60 * 1_000;
/// Default maximum tracked bridged participants.
pub const BRIDGE_MAX_PARTICIPANTS: usize = 128;
/// Default maximum tracked radio-copy aliases.
pub const BRIDGE_MAX_RADIO_ALIASES: usize = 1_000;
/// Default maximum tracked dedup/loop IDs.
pub const BRIDGE_MAX_TRACKED_IDS: usize = 512;
/// Default inbound bridge events per minute (global).
pub const BRIDGE_INBOUND_EVENTS_PER_MINUTE: usize = 600;
/// Default inbound bridge events per minute per signer.
pub const BRIDGE_INBOUND_EVENTS_PER_MINUTE_PER_SIGNER: usize = 120;

const NOSTR_KIND_TEXT_NOTE: u32 = 1;
const NOSTR_KIND_DELETION: u32 = 5;
const NOSTR_KIND_REACTION: u32 = 7;
const NOSTR_KIND_EPHEMERAL_EVENT: u32 = 20_000;
const NOSTR_KIND_GEOHASH_PRESENCE: u32 = 20_001;

// ---------------------------------------------------------------------------
// Privacy Consent & Geohash / Event Freshness Policies
// ---------------------------------------------------------------------------

/// Send-time / live outbound privacy consent for Mesh Bridge mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeOutboundPolicy {
    Allowed,
    Denied,
}

impl BridgeOutboundPolicy {
    /// Captures the outbound policy snapshot from `(enabled, nearby_only)`.
    pub fn capture(enabled: bool, nearby_only: bool) -> Self {
        if enabled && !nearby_only {
            Self::Allowed
        } else {
            Self::Denied
        }
    }

    /// Publication is permitted ONLY if both the send-time snapshot (`self`) and the
    /// live/current policy allow publication.
    /// - A message composed while disabled or `nearby_only` can NEVER be retroactively
    ///   published if the user later enables bridging.
    /// - Toggling bridging off or enabling `nearby_only` immediately blocks queued sends.
    pub fn permits_publication(self, current: Self) -> bool {
        self == Self::Allowed && current == Self::Allowed
    }
}

/// Validates and lowercases a base32 geohash of length `1..=max_len`.
pub fn canonicalize_geohash(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'b'..=b'h' | b'j' | b'k' | b'm' | b'n' | b'p'..=b'z'))
    {
        Some(trimmed)
    } else {
        None
    }
}

/// Canonicalizes a precision-6 bridge rendezvous cell; rejects cells shorter than 6 chars.
pub fn canonicalize_bridge_cell(raw: &str) -> Option<String> {
    let canonical = canonicalize_geohash(raw, CARRIER_MAX_GEOHASH_LEN)?;
    if canonical.len() < BRIDGE_CELL_PRECISION {
        return None;
    }
    Some(canonical[..BRIDGE_CELL_PRECISION].to_owned())
}

#[inline]
pub(crate) fn secs_to_ms_i128(secs: i64) -> i128 {
    let x = i128::from(secs);
    // Exact: 1024 - 16 - 8 = 1000 (never overflows i128 for any i64).
    (x << 10) - (x << 4) - (x << 3)
}

/// Exact, overflow-free symmetric freshness check `|now_ms - created_at_secs * 1000| <= max_age_ms`.
pub fn is_carrier_event_fresh(created_at_secs: i64, now_ms: u64, max_age_ms: u64) -> bool {
    let event_ms = secs_to_ms_i128(created_at_secs);
    let now_i128 = i128::from(now_ms);
    event_ms.abs_diff(now_i128) <= u128::from(max_age_ms)
}

/// Checks whether an event kind is a persistent Place Feed kind (`1`, `5`, `7`).
pub fn is_place_feed_carried_kind(kind: u32) -> bool {
    matches!(
        kind,
        NOSTR_KIND_TEXT_NOTE | NOSTR_KIND_DELETION | NOSTR_KIND_REACTION
    )
}

/// Checks whether an event kind is permitted over Gateway (`20000`, `1`, `5`, `7`).
pub fn is_gateway_supported_kind(kind: u32) -> bool {
    kind == NOSTR_KIND_EPHEMERAL_EVENT || is_place_feed_carried_kind(kind)
}

/// Exact, overflow-free freshness and NIP-40 expiration check for Gateway carriers.
///
/// - Rejects any event whose NIP-40 `expiration` timestamp is `<= now_ms / 1000`.
/// - For Place Feed downlinks (`kind in {1, 5, 7}` and `is_downlink == true`), accepts up to
///   24 hours in the past and up to 15 minutes in the future.
/// - For ephemeral chat (`kind 20000`) or any uplink, requires symmetric `±15 minutes`.
pub fn is_gateway_event_fresh(
    kind: u32,
    created_at_secs: i64,
    expiration_secs: Option<i64>,
    now_ms: u64,
    is_downlink: bool,
) -> bool {
    if let Some(exp) = expiration_secs {
        // Mathematically equivalent to `exp <= floor(now_ms / 1_000)` for all integers.
        if secs_to_ms_i128(exp) <= i128::from(now_ms) {
            return false;
        }
    }
    let event_ms = secs_to_ms_i128(created_at_secs);
    let now_i128 = i128::from(now_ms);
    let delta_ms: i128 = now_i128 - event_ms;
    if is_downlink && is_place_feed_carried_kind(kind) {
        delta_ms <= i128::from(GATEWAY_PLACE_FEED_MAX_DOWNLINK_AGE_MS)
            && delta_ms >= -i128::from(CARRIER_MAX_EVENT_AGE_MS)
    } else {
        delta_ms.unsigned_abs() <= u128::from(CARRIER_MAX_EVENT_AGE_MS)
    }
}

/// Parses a NIP-40 expiration tag value (strict ASCII unsigned decimal, positive).
pub fn parse_nip40_expiration_secs(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val: i64 = trimmed.parse().ok()?;
    (val > 0).then_some(val)
}

/// Returns the earliest valid NIP-40 expiration timestamp present in `tags`, if any.
pub fn earliest_nip40_expiration_secs(tags: &[Vec<String>]) -> Option<i64> {
    let mut earliest: Option<i64> = None;
    for tag in tags {
        if tag.len() >= 2 && tag[0].eq_ignore_ascii_case("expiration") {
            if let Some(ts) = parse_nip40_expiration_secs(&tag[1]) {
                earliest = Some(match earliest {
                    Some(prev) => prev.min(ts),
                    None => ts,
                });
            }
        }
    }
    earliest
}

fn is_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_hex_16(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates structural requirements for a Gateway-carried Nostr event (`TO_GATEWAY` / `FROM_GATEWAY`).
pub fn validate_gateway_event_structure(
    kind: u32,
    content: &str,
    tags: &[Vec<String>],
    canonical_geohash: &str,
    created_at_secs: i64,
    now_ms: u64,
    is_downlink: bool,
) -> bool {
    if !is_gateway_supported_kind(kind) {
        return false;
    }
    if canonicalize_geohash(canonical_geohash, CARRIER_MAX_GEOHASH_LEN).as_deref()
        != Some(canonical_geohash)
    {
        return false;
    }
    let has_g_tag = tags
        .iter()
        .any(|t| t.len() >= 2 && t[0] == "g" && t[1] == canonical_geohash);
    if !has_g_tag {
        return false;
    }
    let kind_ok = match kind {
        NOSTR_KIND_EPHEMERAL_EVENT => true,
        NOSTR_KIND_TEXT_NOTE => {
            content.encode_utf16().count() <= GATEWAY_PLACE_FEED_MAX_CONTENT_CHARS
        }
        NOSTR_KIND_REACTION => {
            // NIP-25 reaction requires non-empty content and at least one 64-hex `e` tag.
            !content.trim().is_empty()
                && tags.iter().any(|t| {
                    t.len() >= 2 && t[0].eq_ignore_ascii_case("e") && is_hex_64(t[1].trim())
                })
        }
        NOSTR_KIND_DELETION => tags
            .iter()
            .any(|t| t.len() >= 2 && t[0].eq_ignore_ascii_case("e") && is_hex_64(t[1].trim())),
        _ => false,
    };
    if !kind_ok {
        return false;
    }
    let exp = earliest_nip40_expiration_secs(tags);
    is_gateway_event_fresh(kind, created_at_secs, exp, now_ms, is_downlink)
}

/// Validated inbound bridge message ready for injection into the `#mesh` timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundBridgeMessage {
    pub message_id: String,
    pub radio_message_id_hint: Option<String>,
    pub sender_nickname: String,
    pub participant_nickname: Option<String>,
    pub sender_pubkey: String,
    pub content: String,
    pub timestamp_ms: i64,
}

/// Classification result for a rendezvous Nostr event arriving via relay or `FROM_BRIDGE` carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeClassifiedEvent {
    Invalid,
    Presence,
    Message(InboundBridgeMessage),
}

/// Validates and classifies a rendezvous event for precision-6 `cell`.
///
/// Mirrors `BridgeEngine.classify` / `BridgeService.classify`:
/// - Fresh within ±15 min (`CARRIER_MAX_EVENT_AGE_MS`)
/// - Canonical lowercase precision-6 `cell`
/// - Matching `["r", cell]` tag
/// - `kind 20001` -> `Presence`
/// - `kind 20000` -> non-blank content <= 16,000 UTF-8 bytes, optional `n` tag nickname,
///   optional untrusted `m` tag radio-copy hint recomputed via `mesh_message_stable_id`.
#[allow(clippy::too_many_arguments)]
pub fn classify_bridge_event(
    event_id: &str,
    pubkey: &str,
    kind: u32,
    created_at_secs: i64,
    content: &str,
    tags: &[Vec<String>],
    cell: &str,
    now_ms: u64,
) -> BridgeClassifiedEvent {
    if !is_carrier_event_fresh(created_at_secs, now_ms, CARRIER_MAX_EVENT_AGE_MS) {
        return BridgeClassifiedEvent::Invalid;
    }
    if canonicalize_bridge_cell(cell).as_deref() != Some(cell) {
        return BridgeClassifiedEvent::Invalid;
    }
    if !tags
        .iter()
        .any(|t| t.len() >= 2 && t[0] == "r" && t[1] == cell)
    {
        return BridgeClassifiedEvent::Invalid;
    }

    match kind {
        NOSTR_KIND_GEOHASH_PRESENCE => BridgeClassifiedEvent::Presence,
        NOSTR_KIND_EPHEMERAL_EVENT => {
            if content.trim().is_empty() || content.len() > BRIDGE_MAX_CONTENT_BYTES {
                return BridgeClassifiedEvent::Invalid;
            }
            let nickname = tags
                .iter()
                .find(|t| t.len() >= 2 && t[0] == "n")
                .map(|t| t[1].trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            let radio_hint = tags
                .iter()
                .find(|t| t.len() >= 4 && t[0] == "m")
                .and_then(|t| {
                    if !is_hex_16(&t[2]) {
                        return None;
                    }
                    let ts_ms: i64 = t[3].parse().ok()?;
                    Some(mesh_message_stable_id(&t[2], ts_ms as u64, content))
                });

            let base_name = nickname.as_deref().unwrap_or("anon");
            let suffix: String = pubkey
                .chars()
                .rev()
                .take(4)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();

            BridgeClassifiedEvent::Message(InboundBridgeMessage {
                message_id: event_id.to_owned(),
                radio_message_id_hint: radio_hint,
                sender_nickname: format!("{base_name}#{suffix}"),
                participant_nickname: nickname,
                sender_pubkey: pubkey.to_owned(),
                content: content.to_owned(),
                timestamp_ms: created_at_secs.saturating_mul(1_000),
            })
        }
        _ => BridgeClassifiedEvent::Invalid,
    }
}

// ---------------------------------------------------------------------------
// Bounded Primitives (FIFO ID Set, Sliding-Window Rate Tracker, Token Bucket)
// ---------------------------------------------------------------------------

/// Insertion-ordered bounded ID set that evicts the oldest entry past `capacity`.
#[derive(Debug, Clone)]
pub struct BoundedIdSet {
    capacity: usize,
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl BoundedIdSet {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            set: HashSet::with_capacity(cap.min(64)),
            order: VecDeque::with_capacity(cap.min(64)),
        }
    }

    /// Inserts `id`. Returns `false` if already present, `true` if newly inserted.
    pub fn add(&mut self, id: String) -> bool {
        if self.set.contains(&id) {
            return false;
        }
        self.set.insert(id.clone());
        self.order.push_back(id);
        while self.order.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        true
    }

    pub fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    pub fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

/// Per-key sliding-window rate limiter with a hard cap on distinct keys so rotating
/// spoofed depositor peer IDs or throwaway pubkeys cannot grow memory without bound.
#[derive(Debug, Clone)]
pub struct BoundedRateTracker {
    max_events_per_window: usize,
    window_ms: u64,
    max_tracked_keys: usize,
    events_by_key: HashMap<String, VecDeque<u64>>,
    recency: VecDeque<String>,
}

impl BoundedRateTracker {
    pub fn new(max_events_per_window: usize, window_ms: u64, max_tracked_keys: usize) -> Self {
        Self {
            max_events_per_window,
            window_ms,
            max_tracked_keys: max_tracked_keys.max(1),
            events_by_key: HashMap::new(),
            recency: VecDeque::new(),
        }
    }

    /// Whether [`Self::allow`] would admit `key` at `now_ms`, without charging anything.
    pub fn has_capacity(&self, key: &str, now_ms: u64) -> bool {
        let cutoff = now_ms.saturating_sub(self.window_ms);
        // `allow` pulls timestamps ahead of `now_ms` back to `now_ms` (>= cutoff), so every
        // recorded timestamp >= cutoff still occupies capacity.
        let used = self
            .events_by_key
            .get(key)
            .map_or(0, |times| times.iter().filter(|&&t| t >= cutoff).count());
        used < self.max_events_per_window
    }

    pub fn allow(&mut self, key: &str, now_ms: u64) -> bool {
        let cutoff = now_ms.saturating_sub(self.window_ms);
        if let Some(times) = self.events_by_key.get_mut(key) {
            crate::pull_back_future_stamps(times, now_ms);
            while let Some(&front) = times.front() {
                if front < cutoff {
                    times.pop_front();
                } else {
                    break;
                }
            }
            if times.len() >= self.max_events_per_window {
                if times.is_empty() {
                    self.events_by_key.remove(key);
                }
                return false;
            }
            times.push_back(now_ms);
            self.touch_recency(key);
            return true;
        }

        if self.max_events_per_window == 0 {
            return false;
        }

        if self.events_by_key.len() >= self.max_tracked_keys {
            self.prune_inactive(cutoff);
            while self.events_by_key.len() >= self.max_tracked_keys {
                if let Some(oldest) = self.recency.pop_front() {
                    self.events_by_key.remove(&oldest);
                } else {
                    break;
                }
            }
        }

        let mut q = VecDeque::with_capacity(4);
        q.push_back(now_ms);
        self.events_by_key.insert(key.to_owned(), q);
        self.recency.push_back(key.to_owned());
        true
    }

    fn touch_recency(&mut self, key: &str) {
        if let Some(pos) = self.recency.iter().position(|k| k == key) {
            self.recency.remove(pos);
        }
        self.recency.push_back(key.to_owned());
    }

    fn prune_inactive(&mut self, cutoff: u64) {
        let mut empty_keys = Vec::new();
        for (k, times) in &mut self.events_by_key {
            while let Some(&front) = times.front() {
                if front < cutoff {
                    times.pop_front();
                } else {
                    break;
                }
            }
            if times.is_empty() {
                empty_keys.push(k.clone());
            }
        }
        for k in empty_keys {
            self.events_by_key.remove(&k);
        }
        self.recency.retain(|k| self.events_by_key.contains_key(k));
    }

    pub fn clear(&mut self) {
        self.events_by_key.clear();
        self.recency.clear();
    }

    pub fn tracked_key_count(&self) -> usize {
        self.events_by_key.len()
    }
}

/// Token bucket bounding expensive Schnorr signature verifications before signer identity
/// is trusted. Independent of accepted-event counters so forged packets never poison dedup.
#[derive(Debug, Clone)]
pub struct TokenBucketLimiter {
    capacity_per_minute: f64,
    tokens: f64,
    last_refill_ms: Option<u64>,
}

impl TokenBucketLimiter {
    pub fn new(capacity_per_minute: u32) -> Self {
        let cap = f64::from(capacity_per_minute);
        Self {
            capacity_per_minute: cap,
            tokens: cap,
            last_refill_ms: None,
        }
    }

    pub fn allow(&mut self, now_ms: u64) -> bool {
        if let Some(prev) = self.last_refill_ms {
            let elapsed_ms = now_ms.saturating_sub(prev);
            let refill = (elapsed_ms as f64) * self.capacity_per_minute / 60_000.0;
            self.tokens = (self.tokens + refill).min(self.capacity_per_minute);
        }
        self.last_refill_ms = Some(now_ms);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }

    pub fn reset(&mut self) {
        self.tokens = self.capacity_per_minute;
        self.last_refill_ms = None;
    }
}

// ---------------------------------------------------------------------------
// Shared Carrier Relay Engine (Loop Prevention, Uplink Queue, Paced Downlink)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierRelayConfig {
    pub max_queued_uplinks: usize,
    pub max_queued_uplinks_per_depositor: usize,
    pub uplink_events_per_minute_per_depositor: usize,
    pub downlink_events_per_minute: usize,
    pub max_pending_downlinks: usize,
    pub max_event_age_ms: u64,
    pub max_tracked_event_ids: usize,
    pub signature_attempts_per_minute: u32,
}

impl Default for CarrierRelayConfig {
    fn default() -> Self {
        Self {
            max_queued_uplinks: 20,
            max_queued_uplinks_per_depositor: 5,
            uplink_events_per_minute_per_depositor: 10,
            downlink_events_per_minute: 30,
            max_pending_downlinks: 30,
            max_event_age_ms: CARRIER_MAX_EVENT_AGE_MS,
            max_tracked_event_ids: BRIDGE_MAX_TRACKED_IDS,
            signature_attempts_per_minute: 720,
        }
    }
}

impl CarrierRelayConfig {
    /// Canonical Mesh Bridge preset (20 downlinks/min to conserve BLE airtime).
    pub fn bridge_default() -> Self {
        Self {
            downlink_events_per_minute: 20,
            ..Self::default()
        }
    }

    /// Canonical Internet Gateway preset (30 downlinks/min).
    pub fn gateway_default() -> Self {
        Self::default()
    }
}

/// Queued uplink event awaiting relay connectivity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedUplinkItem {
    pub depositor: String,
    pub scope: String,
    pub event_id: String,
    pub created_at_secs: i64,
    pub event_json: String,
}

/// Pending downlink event awaiting paced BLE broadcast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDownlinkItem {
    pub scope: String,
    pub event_id: String,
    pub created_at_secs: i64,
    pub event_json: String,
    pub allow_published_event: bool,
    pub live_location_token: Option<i64>,
    pub radio_message_id_hint: Option<String>,
}

/// Result of popping due downlinks within the 60-second airtime budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownlinkDrainBatch {
    pub ready: Vec<PendingDownlinkItem>,
    pub next_retry_delay_ms: Option<u64>,
}

/// Shared loop-prevention, uplink-queueing, and paced downlink-drain engine
/// backing both Mesh Bridge and Internet Gateway modes.
#[derive(Debug, Clone)]
pub struct CarrierRelayState {
    config: CarrierRelayConfig,
    mesh_broadcast_event_ids: BoundedIdSet,
    published_event_ids: BoundedIdSet,
    rebroadcast_event_ids: BoundedIdSet,
    relayed_directed_event_ids: BoundedIdSet,
    uplink_rate: BoundedRateTracker,
    signature_rate: TokenBucketLimiter,
    queued_uplinks: VecDeque<QueuedUplinkItem>,
    pending_downlinks: VecDeque<PendingDownlinkItem>,
    downlink_send_times: VecDeque<u64>,
}

impl CarrierRelayState {
    pub fn new(mut config: CarrierRelayConfig) -> Self {
        let cap = config.max_tracked_event_ids.max(1);
        config.max_queued_uplinks = config.max_queued_uplinks.max(1);
        Self {
            mesh_broadcast_event_ids: BoundedIdSet::new(cap),
            published_event_ids: BoundedIdSet::new(cap),
            rebroadcast_event_ids: BoundedIdSet::new(cap),
            relayed_directed_event_ids: BoundedIdSet::new(cap),
            uplink_rate: BoundedRateTracker::new(
                config.uplink_events_per_minute_per_depositor,
                RATE_WINDOW_MS,
                cap,
            ),
            signature_rate: TokenBucketLimiter::new(config.signature_attempts_per_minute),
            queued_uplinks: VecDeque::new(),
            pending_downlinks: VecDeque::new(),
            downlink_send_times: VecDeque::new(),
            config,
        }
    }

    pub fn is_fresh(&self, created_at_secs: i64, now_ms: u64) -> bool {
        is_carrier_event_fresh(created_at_secs, now_ms, self.config.max_event_age_ms)
    }

    // --- Loop-prevention sets (Rules 1, 2, 3 + directed relay dedup) ---

    pub fn mark_mesh_broadcast(&mut self, event_id: String) -> bool {
        self.mesh_broadcast_event_ids.add(event_id)
    }

    pub fn has_mesh_broadcast(&self, event_id: &str) -> bool {
        self.mesh_broadcast_event_ids.contains(event_id)
    }

    pub fn mark_published(&mut self, event_id: String) -> bool {
        self.published_event_ids.add(event_id)
    }

    pub fn has_published(&self, event_id: &str) -> bool {
        self.published_event_ids.contains(event_id)
    }

    pub fn mark_rebroadcast(&mut self, event_id: String) -> bool {
        self.rebroadcast_event_ids.add(event_id)
    }

    pub fn has_rebroadcast(&self, event_id: &str) -> bool {
        self.rebroadcast_event_ids.contains(event_id)
    }

    pub fn mark_relayed_directed(&mut self, event_id: String) -> bool {
        self.relayed_directed_event_ids.add(event_id)
    }

    pub fn has_relayed_directed(&self, event_id: &str) -> bool {
        self.relayed_directed_event_ids.contains(event_id)
    }

    pub fn is_already_handled_for_uplink(&self, event_id: &str) -> bool {
        self.mesh_broadcast_event_ids.contains(event_id)
            || self.published_event_ids.contains(event_id)
            || self.queued_uplinks.iter().any(|u| u.event_id == event_id)
    }

    pub fn is_already_handled_for_downlink(
        &self,
        event_id: &str,
        allow_published_event: bool,
    ) -> bool {
        self.mesh_broadcast_event_ids.contains(event_id)
            || (!allow_published_event && self.published_event_ids.contains(event_id))
            || self.rebroadcast_event_ids.contains(event_id)
            || self
                .pending_downlinks
                .iter()
                .any(|d| d.event_id == event_id)
    }

    pub fn is_already_relayed_or_known(&self, event_id: &str) -> bool {
        self.relayed_directed_event_ids.contains(event_id)
            || self.mesh_broadcast_event_ids.contains(event_id)
            || self.published_event_ids.contains(event_id)
    }

    // --- Rate gates ---

    pub fn allow_uplink_deposit(&mut self, depositor: &str, now_ms: u64) -> bool {
        self.uplink_rate.allow(depositor, now_ms)
    }

    pub fn allow_signature_attempt(&mut self, now_ms: u64) -> bool {
        self.signature_rate.allow(now_ms)
    }

    // --- Uplink queue ---

    pub fn enqueue_uplink(&mut self, item: QueuedUplinkItem) -> bool {
        if self.published_event_ids.contains(&item.event_id)
            || self
                .queued_uplinks
                .iter()
                .any(|u| u.event_id == item.event_id)
        {
            return false;
        }
        let from_depositor = self
            .queued_uplinks
            .iter()
            .filter(|u| u.depositor == item.depositor)
            .count();
        if from_depositor >= self.config.max_queued_uplinks_per_depositor {
            return false;
        }
        if self.config.max_queued_uplinks == 0 {
            return false;
        }
        while self.queued_uplinks.len() >= self.config.max_queued_uplinks {
            self.queued_uplinks.pop_front();
        }
        self.queued_uplinks.push_back(item);
        true
    }

    /// Takes all queued uplinks that are still fresh at `now_ms` and have not been published or
    /// seen via mesh broadcast. Receivers reject events outside the freshness window, so an
    /// uplink that went stale while relays were offline is dropped.
    pub fn take_fresh_queued_uplinks_for_drain(&mut self, now_ms: u64) -> Vec<QueuedUplinkItem> {
        let mut items = self.take_queued_uplinks_for_drain();
        items.retain(|item| self.is_fresh(item.created_at_secs, now_ms));
        items
    }

    /// Takes all queued uplinks that have not been published or seen via mesh broadcast, without
    /// checking their age.
    pub fn take_queued_uplinks_for_drain(&mut self) -> Vec<QueuedUplinkItem> {
        let mut out = Vec::with_capacity(self.queued_uplinks.len());
        while let Some(item) = self.queued_uplinks.pop_front() {
            if self.published_event_ids.contains(&item.event_id)
                || self.mesh_broadcast_event_ids.contains(&item.event_id)
            {
                continue;
            }
            out.push(item);
        }
        out
    }

    pub fn queued_uplink_count(&self) -> usize {
        self.queued_uplinks.len()
    }

    // --- Downlink queue & paced drain ---

    /// Enqueues a downlink event unless already handled by loop suppression or already pending.
    /// Returns `true` if queued.
    pub fn enqueue_downlink(&mut self, item: PendingDownlinkItem) -> bool {
        if self.is_already_handled_for_downlink(&item.event_id, item.allow_published_event) {
            return false;
        }
        self.pending_downlinks.push_back(item);
        while self.pending_downlinks.len() > self.config.max_pending_downlinks {
            // Drop-oldest: fresher chat is worth more, and dropped items stay retryable.
            self.pending_downlinks.pop_front();
        }
        true
    }

    pub fn remove_pending_downlinks_by_radio_hint(&mut self, stable_message_id: &str) {
        self.pending_downlinks
            .retain(|d| d.radio_message_id_hint.as_deref() != Some(stable_message_id));
    }

    pub fn pending_downlink_count(&self) -> usize {
        self.pending_downlinks.len()
    }

    /// Pops the next eligible pending downlink item if within the 60-second airtime budget.
    /// Automatically skips items that became loop-suppressed while queued.
    pub fn pop_next_downlink(&mut self, now_ms: u64) -> Option<PendingDownlinkItem> {
        self.trim_downlink_send_times(now_ms);
        if self.downlink_send_times.len() >= self.config.downlink_events_per_minute {
            return None;
        }
        while let Some(item) = self.pending_downlinks.pop_front() {
            if self.mesh_broadcast_event_ids.contains(&item.event_id)
                || (!item.allow_published_event
                    && self.published_event_ids.contains(&item.event_id))
                || self.rebroadcast_event_ids.contains(&item.event_id)
            {
                continue;
            }
            return Some(item);
        }
        None
    }

    /// Records that a popped downlink was actually emitted onto BLE, enforcing Rule 3
    /// (marked ONLY after emit succeeds) and charging the 60-second airtime budget.
    pub fn record_downlink_emitted(&mut self, event_id: String, now_ms: u64) {
        self.rebroadcast_event_ids.add(event_id);
        self.trim_downlink_send_times(now_ms);
        self.downlink_send_times.push_back(now_ms);
    }

    /// Computes how many milliseconds to wait before the next paced drain tick if pending
    /// downlinks remain after draining up to the per-minute budget.
    pub fn next_downlink_drain_delay_ms(&mut self, now_ms: u64) -> Option<u64> {
        self.trim_downlink_send_times(now_ms);
        if self.pending_downlinks.is_empty() {
            return None;
        }
        let oldest = self.downlink_send_times.front().copied().unwrap_or(now_ms);
        let elapsed = now_ms.saturating_sub(oldest);
        Some(RATE_WINDOW_MS.saturating_sub(elapsed).max(50))
    }

    fn trim_downlink_send_times(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(RATE_WINDOW_MS);
        crate::pull_back_future_stamps(&mut self.downlink_send_times, now_ms);
        while let Some(&front) = self.downlink_send_times.front() {
            if front < cutoff {
                self.downlink_send_times.pop_front();
            } else {
                break;
            }
        }
    }

    pub fn clear_pending_downlinks(&mut self) {
        self.pending_downlinks.clear();
    }

    pub fn clear_queues_and_rate_state(&mut self) {
        self.queued_uplinks.clear();
        self.pending_downlinks.clear();
        self.uplink_rate.clear();
    }

    pub fn reset_all(&mut self) {
        self.clear_queues_and_rate_state();
        self.mesh_broadcast_event_ids.clear();
        self.published_event_ids.clear();
        self.rebroadcast_event_ids.clear();
        self.relayed_directed_event_ids.clear();
        self.downlink_send_times.clear();
        self.signature_rate.reset();
    }
}

// ---------------------------------------------------------------------------
// Bridge Timeline Alias & Participant Roster Tracker
// ---------------------------------------------------------------------------

/// A remote participant visible across the mesh bridge (fresh within 10 min).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgedParticipant {
    pub pubkey: String,
    pub nickname: Option<String>,
    pub last_seen_ms: u64,
}

/// Manages Bridge inbound rate limiting, radio-wins alias tracking, and the bounded
/// bridged participant roster.
#[derive(Debug, Clone)]
pub struct BridgeTimelineTracker {
    received_event_ids: BoundedIdSet,
    injected_event_ids: BoundedIdSet,
    observed_radio_message_ids: BoundedIdSet,
    global_inbound_rate: BoundedRateTracker,
    per_signer_inbound_rate: BoundedRateTracker,
    /// Insertion-ordered `(event_id, radio_message_id_hint)` pairs.
    injected_radio_aliases: VecDeque<(String, String)>,
    participants: HashMap<String, BridgedParticipant>,
}

impl Default for BridgeTimelineTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl BridgeTimelineTracker {
    pub fn new() -> Self {
        Self {
            received_event_ids: BoundedIdSet::new(BRIDGE_MAX_TRACKED_IDS),
            injected_event_ids: BoundedIdSet::new(BRIDGE_MAX_TRACKED_IDS),
            observed_radio_message_ids: BoundedIdSet::new(BRIDGE_MAX_TRACKED_IDS),
            global_inbound_rate: BoundedRateTracker::new(
                BRIDGE_INBOUND_EVENTS_PER_MINUTE,
                RATE_WINDOW_MS,
                1,
            ),
            per_signer_inbound_rate: BoundedRateTracker::new(
                BRIDGE_INBOUND_EVENTS_PER_MINUTE_PER_SIGNER,
                RATE_WINDOW_MS,
                BRIDGE_MAX_TRACKED_IDS,
            ),
            injected_radio_aliases: VecDeque::new(),
            participants: HashMap::new(),
        }
    }

    pub fn mark_received_event(&mut self, event_id: String) -> bool {
        self.received_event_ids.add(event_id)
    }

    pub fn mark_injected_event(&mut self, event_id: String) -> bool {
        self.injected_event_ids.add(event_id)
    }

    pub fn has_observed_radio_message(&self, stable_message_id: &str) -> bool {
        self.observed_radio_message_ids.contains(stable_message_id)
    }

    /// Charges the global and per-signer budgets together, or neither: a signer over its own
    /// limit must not use up the budget shared by everyone else.
    pub fn allow_inbound(&mut self, signer_pubkey: &str, now_ms: u64) -> bool {
        self.global_inbound_rate.has_capacity("*", now_ms)
            && self.per_signer_inbound_rate.allow(signer_pubkey, now_ms)
            && self.global_inbound_rate.allow("*", now_ms)
    }

    /// Records a newly injected bridge row's untrusted radio hint.
    /// Returns candidate oldest event IDs exceeding `BRIDGE_MAX_RADIO_ALIASES` so the caller
    /// can check timeline liveness and call [`evict_radio_aliases`] on dead entries.
    pub fn record_radio_alias(
        &mut self,
        event_id: String,
        radio_message_id: String,
    ) -> Vec<String> {
        if self
            .injected_radio_aliases
            .iter()
            .any(|(eid, _)| eid == &event_id)
        {
            return Vec::new();
        }
        self.injected_radio_aliases
            .push_back((event_id, radio_message_id));
        if self.injected_radio_aliases.len() <= BRIDGE_MAX_RADIO_ALIASES {
            return Vec::new();
        }
        self.injected_radio_aliases
            .iter()
            .map(|(eid, _)| eid.clone())
            .collect()
    }

    pub fn evict_radio_aliases(&mut self, dead_event_ids: &[String]) {
        if dead_event_ids.is_empty() {
            return;
        }
        let dead: HashSet<&str> = dead_event_ids.iter().map(String::as_str).collect();
        self.injected_radio_aliases
            .retain(|(eid, _)| !dead.contains(eid.as_str()));
    }

    /// Called after an authenticated radio packet arrives: records `stable_message_id` and
    /// returns all previously injected bridged `event_id`s that claimed the same hint (so the
    /// caller removes those bridged rows — enforcing the Radio-Wins invariant).
    pub fn on_authenticated_radio_message(&mut self, stable_message_id: String) -> Vec<String> {
        if stable_message_id.trim().is_empty() {
            return Vec::new();
        }
        self.observed_radio_message_ids
            .add(stable_message_id.clone());
        let mut evicted = Vec::new();
        self.injected_radio_aliases.retain(|(eid, hint)| {
            if hint == &stable_message_id {
                evicted.push(eid.clone());
                false
            } else {
                true
            }
        });
        evicted
    }

    /// Records or updates a bridged participant (capped at `BRIDGE_MAX_PARTICIPANTS`).
    pub fn record_participant(&mut self, pubkey: String, nickname: Option<String>, now_ms: u64) {
        self.prune_participants_inner(now_ms);
        if !self.participants.contains_key(&pubkey)
            && self.participants.len() >= BRIDGE_MAX_PARTICIPANTS
        {
            if let Some(oldest_key) = self
                .participants
                .iter()
                .min_by_key(|(_, p)| p.last_seen_ms)
                .map(|(k, _)| k.clone())
            {
                self.participants.remove(&oldest_key);
            }
        }
        let trimmed = nickname
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let resolved_name = trimmed.or_else(|| {
            self.participants
                .get(&pubkey)
                .and_then(|prev| prev.nickname.clone())
        });
        self.participants.insert(
            pubkey.clone(),
            BridgedParticipant {
                pubkey,
                nickname: resolved_name,
                last_seen_ms: now_ms,
            },
        );
    }

    /// Prunes stale participants (> 10 min old). Returns `true` if any were removed.
    pub fn prune_participants(&mut self, now_ms: u64) -> bool {
        let before = self.participants.len();
        self.prune_participants_inner(now_ms);
        self.participants.len() != before
    }

    fn prune_participants_inner(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(BRIDGE_PARTICIPANT_FRESHNESS_MS);
        self.participants.retain(|_, p| {
            if p.last_seen_ms > now_ms {
                p.last_seen_ms = now_ms;
            }
            p.last_seen_ms >= cutoff
        });
    }

    /// Removes a blocked sender (case-insensitive pubkey match). Returns `true` if removed.
    pub fn remove_participant(&mut self, pubkey_hex: &str) -> bool {
        let normalized = pubkey_hex.trim();
        if normalized.is_empty() {
            return false;
        }
        let before = self.participants.len();
        self.participants
            .retain(|k, _| !k.eq_ignore_ascii_case(normalized));
        self.participants.len() != before
    }

    /// Returns active participants sorted newest-seen first.
    pub fn sorted_participants(&self) -> Vec<BridgedParticipant> {
        let mut list: Vec<BridgedParticipant> = self.participants.values().cloned().collect();
        bitchat_wire::compact_sort_unstable_by(&mut list, |a, b| {
            b.last_seen_ms
                .cmp(&a.last_seen_ms)
                .then_with(|| a.pubkey.cmp(&b.pubkey))
        });
        list
    }

    /// Computes delay until the earliest participant expires (minimum 1,000 ms), or `None` if empty.
    pub fn next_participant_prune_delay_ms(&self, now_ms: u64) -> Option<u64> {
        let earliest = self
            .participants
            .values()
            .map(|p| p.last_seen_ms.min(now_ms))
            .min()?;
        let expires_at = earliest.saturating_add(BRIDGE_PARTICIPANT_FRESHNESS_MS);
        Some(expires_at.saturating_sub(now_ms).max(1_000))
    }

    pub fn clear_on_disable(&mut self) {
        self.global_inbound_rate.clear();
        self.per_signer_inbound_rate.clear();
        self.participants.clear();
    }

    pub fn reset_all(&mut self) {
        self.received_event_ids.clear();
        self.injected_event_ids.clear();
        self.observed_radio_message_ids.clear();
        self.injected_radio_aliases.clear();
        self.clear_on_disable();
    }
}

// ---------------------------------------------------------------------------
// Verified-First Carrier Admission & Gateway / Bridge Session Engines
// ---------------------------------------------------------------------------

/// Decision returned by verified-first carrier uplink admission.
///
/// Guarantees that signature verification ALWAYS runs BEFORE `allow_uplink_deposit` is charged,
/// preventing forged unsigned BLE packets from exhausting a legitimate depositor's rate quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierUplinkAdmission {
    Accepted,
    RejectedStale,
    RejectedDuplicate,
    RejectedSignatureRateLimited,
    RejectedInvalidSignature,
    RejectedDepositorRateLimited,
}

impl CarrierUplinkAdmission {
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// Pure helper enforcing verified-first carrier admission ordering (proven in Kani).
pub fn evaluate_verified_first_uplink(
    is_fresh: bool,
    is_duplicate: bool,
    sig_budget_ok: bool,
    sig_valid: bool,
    depositor_quota_ok: bool,
) -> (CarrierUplinkAdmission, bool) {
    if !is_fresh {
        return (CarrierUplinkAdmission::RejectedStale, false);
    }
    if is_duplicate {
        return (CarrierUplinkAdmission::RejectedDuplicate, false);
    }
    if !sig_budget_ok {
        return (CarrierUplinkAdmission::RejectedSignatureRateLimited, false);
    }
    if !sig_valid {
        return (CarrierUplinkAdmission::RejectedInvalidSignature, false);
    }
    // Depositor quota is ONLY evaluated/charged after signature verification succeeded!
    if !depositor_quota_ok {
        return (CarrierUplinkAdmission::RejectedDepositorRateLimited, true);
    }
    (CarrierUplinkAdmission::Accepted, true)
}

impl CarrierRelayState {
    /// Runs the verified-first uplink admission pipeline:
    /// freshness -> duplicate check -> signature rate limit -> `verify_sig()` -> depositor quota.
    pub fn admit_uplink_with_verifier<F>(
        &mut self,
        depositor: &str,
        event_id: &str,
        is_fresh_ok: bool,
        now_ms: u64,
        verify_sig: F,
    ) -> CarrierUplinkAdmission
    where
        F: FnOnce() -> bool,
    {
        if !is_fresh_ok {
            return CarrierUplinkAdmission::RejectedStale;
        }
        if self.is_already_handled_for_uplink(event_id) {
            return CarrierUplinkAdmission::RejectedDuplicate;
        }
        if !self.allow_signature_attempt(now_ms) {
            return CarrierUplinkAdmission::RejectedSignatureRateLimited;
        }
        if !verify_sig() {
            return CarrierUplinkAdmission::RejectedInvalidSignature;
        }
        if !self.allow_uplink_deposit(depositor, now_ms) {
            return CarrierUplinkAdmission::RejectedDepositorRateLimited;
        }
        CarrierUplinkAdmission::Accepted
    }

    /// Runs the verified-first directed relay gate (for forwarding `TO_GATEWAY` / `TO_BRIDGE`
    /// packets addressed to another peer without charging depositor quotas or local injection).
    pub fn admit_directed_relay_with_verifier<F>(
        &mut self,
        event_id: String,
        is_fresh_ok: bool,
        now_ms: u64,
        verify_sig: F,
    ) -> bool
    where
        F: FnOnce() -> bool,
    {
        if !is_fresh_ok || self.is_already_relayed_or_known(&event_id) {
            return false;
        }
        if !self.allow_signature_attempt(now_ms) || !verify_sig() {
            return false;
        }
        self.mark_relayed_directed(event_id)
    }

    /// Pops all currently due downlinks within the 60-second airtime budget and computes any
    /// remaining retry delay. Note: callers MUST still call [`Self::record_downlink_emitted`]
    /// for each item actually sent (Rule 3).
    pub fn drain_due_downlinks(&mut self, now_ms: u64) -> DownlinkDrainBatch {
        let mut ready = Vec::new();
        self.trim_downlink_send_times(now_ms);
        let budget = self
            .config
            .downlink_events_per_minute
            .saturating_sub(self.downlink_send_times.len());
        while ready.len() < budget {
            let Some(item) = self.pop_next_downlink(now_ms) else {
                break;
            };
            ready.push(item);
        }
        let next_retry_delay_ms = self.next_downlink_drain_delay_ms(now_ms);
        DownlinkDrainBatch {
            ready,
            next_retry_delay_ms,
        }
    }
}

/// Outcome of admitting an inbound mesh carrier on [`GatewaySessionState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayCarrierOutcome {
    Rejected,
    /// Accepted a verified `TO_GATEWAY` uplink deposit: caller should publish to geo relays
    /// (or rely on the queued uplink if disconnected), inject locally if viewing `geohash`,
    /// and drain due `FROM_GATEWAY` downlinks for offline mesh-island fanout.
    AcceptedUplink {
        geohash: String,
        is_place_feed: bool,
        should_publish_now: bool,
        queued_for_later: bool,
        offline_island_fanout_enqueued: bool,
    },
    /// Accepted a verified passive `FROM_GATEWAY` downlink broadcast.
    DeliverDownlink {
        geohash: String,
        is_place_feed: bool,
        should_inject: bool,
    },
}

/// Counters snapshot for [`GatewaySessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GatewayCounters {
    pub uplinks_sent: u64,
    pub uplinks_accepted: u64,
    pub downlinks_sent: u64,
    pub downlinks_received: u64,
}

/// Maximum own kind-1 / kind-7 uplinks held while network activation is paused (iOS `GatewayService`).
pub const GATEWAY_MAX_HELD_OWN_UPLINKS: usize = 20;

/// Own Place Feed event held while gateway network activation is unavailable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldOwnGatewayUplink {
    pub event_id: String,
    pub geohash: String,
    pub kind: u32,
    pub event_json: String,
    pub mirror_to_default_relays: bool,
}

/// Sans-I/O Internet Gateway session state machine enforcing:
/// - Full `[20000, 1, 7, 5]` kind support (including NIP-09 kind `5` deletions & NIP-40 expiry)
/// - Verified-first uplink admission (Schnorr strictly BEFORE depositor quota)
/// - Automatic offline-island `FROM_GATEWAY` fanout on accepted `TO_GATEWAY` deposits
/// - Passive `FROM_GATEWAY` verification even when gateway mode is disabled
#[derive(Debug, Clone)]
pub struct GatewaySessionState {
    relay: CarrierRelayState,
    enabled: bool,
    counters: GatewayCounters,
    held_own_uplinks: VecDeque<HeldOwnGatewayUplink>,
}

impl Default for GatewaySessionState {
    fn default() -> Self {
        Self::new()
    }
}

impl GatewaySessionState {
    pub fn new() -> Self {
        Self {
            relay: CarrierRelayState::new(CarrierRelayConfig::gateway_default()),
            enabled: false,
            counters: GatewayCounters::default(),
            held_own_uplinks: VecDeque::new(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        if self.enabled == enabled {
            return;
        }
        self.enabled = enabled;
        if !enabled {
            self.relay.clear_queues_and_rate_state();
        }
    }

    pub fn counters(&self) -> GatewayCounters {
        self.counters
    }

    pub fn queued_uplink_count(&self) -> usize {
        self.relay.queued_uplink_count()
    }

    pub fn pending_downlink_count(&self) -> usize {
        self.relay.pending_downlink_count()
    }

    pub fn held_own_uplink_count(&self) -> usize {
        self.held_own_uplinks.len()
    }

    /// Holds an own kind-1 or kind-7 Place Feed uplink while network activation is paused.
    /// Deduplicates by `event_id` and drops oldest past `GATEWAY_MAX_HELD_OWN_UPLINKS (20)`.
    pub fn hold_own_uplink(&mut self, item: HeldOwnGatewayUplink) -> bool {
        if !matches!(item.kind, 1 | 7) || item.event_id.is_empty() {
            return false;
        }
        if self
            .held_own_uplinks
            .iter()
            .any(|existing| existing.event_id == item.event_id)
        {
            return false;
        }
        while self.held_own_uplinks.len() >= GATEWAY_MAX_HELD_OWN_UPLINKS {
            self.held_own_uplinks.pop_front();
        }
        self.held_own_uplinks.push_back(item);
        true
    }

    /// Drains all held own uplinks in FIFO order for publication when network activation resumes.
    pub fn drain_held_own_uplinks(&mut self) -> Vec<HeldOwnGatewayUplink> {
        self.held_own_uplinks.drain(..).collect()
    }

    pub fn wipe(&mut self) {
        self.enabled = false;
        self.relay.reset_all();
        self.counters = GatewayCounters::default();
        self.held_own_uplinks.clear();
    }

    /// Evaluates an inbound `TO_GATEWAY` or `FROM_GATEWAY` carrier using caller-provided Schnorr
    /// verification (`verify_sig` is ONLY called after cheap structural/freshness/dedup/rate checks
    /// pass, and ALWAYS runs before depositor quota is charged).
    #[allow(clippy::too_many_arguments)]
    pub fn admit_mesh_carrier<F>(
        &mut self,
        direction: bitchat_wire::NostrCarrierDirection,
        carrier_geohash: &str,
        event_id: &str,
        kind: u32,
        created_at_secs: i64,
        content: &str,
        tags: &[Vec<String>],
        event_json: &str,
        from_peer_id: &str,
        directed_to_us: bool,
        relays_connected: bool,
        now_ms: u64,
        verify_sig: F,
    ) -> GatewayCarrierOutcome
    where
        F: FnOnce() -> bool,
    {
        let Some(canonical) = canonicalize_geohash(carrier_geohash, CARRIER_MAX_GEOHASH_LEN) else {
            return GatewayCarrierOutcome::Rejected;
        };
        if canonical != carrier_geohash {
            return GatewayCarrierOutcome::Rejected;
        }
        match direction {
            bitchat_wire::NostrCarrierDirection::ToGateway => {
                if !self.enabled || !directed_to_us {
                    return GatewayCarrierOutcome::Rejected;
                }
                let valid_struct = validate_gateway_event_structure(
                    kind,
                    content,
                    tags,
                    &canonical,
                    created_at_secs,
                    now_ms,
                    false,
                );
                if !valid_struct {
                    return GatewayCarrierOutcome::Rejected;
                }
                let admission = self.relay.admit_uplink_with_verifier(
                    from_peer_id,
                    event_id,
                    true,
                    now_ms,
                    verify_sig,
                );
                if !admission.is_accepted() {
                    return GatewayCarrierOutcome::Rejected;
                }

                let queued_for_later = if relays_connected {
                    false
                } else {
                    self.relay.enqueue_uplink(QueuedUplinkItem {
                        depositor: from_peer_id.to_owned(),
                        scope: canonical.clone(),
                        event_id: event_id.to_owned(),
                        created_at_secs,
                        event_json: event_json.to_owned(),
                    })
                };
                if !relays_connected && !queued_for_later {
                    return GatewayCarrierOutcome::Rejected;
                }

                self.counters.uplinks_accepted = self.counters.uplinks_accepted.saturating_add(1);
                let fanout_enqueued = self.relay.enqueue_downlink(PendingDownlinkItem {
                    scope: canonical.clone(),
                    event_id: event_id.to_owned(),
                    created_at_secs,
                    event_json: event_json.to_owned(),
                    allow_published_event: true,
                    live_location_token: None,
                    radio_message_id_hint: None,
                });

                GatewayCarrierOutcome::AcceptedUplink {
                    geohash: canonical,
                    is_place_feed: is_place_feed_carried_kind(kind),
                    should_publish_now: relays_connected,
                    queued_for_later,
                    offline_island_fanout_enqueued: fanout_enqueued,
                }
            }
            bitchat_wire::NostrCarrierDirection::FromGateway => {
                if directed_to_us {
                    return GatewayCarrierOutcome::Rejected;
                }
                let valid_struct = validate_gateway_event_structure(
                    kind,
                    content,
                    tags,
                    &canonical,
                    created_at_secs,
                    now_ms,
                    true,
                );
                if !valid_struct {
                    return GatewayCarrierOutcome::Rejected;
                }
                if !self.relay.allow_signature_attempt(now_ms) || !verify_sig() {
                    return GatewayCarrierOutcome::Rejected;
                }
                let newly_seen = self.relay.mark_mesh_broadcast(event_id.to_owned());
                if newly_seen {
                    self.counters.downlinks_received =
                        self.counters.downlinks_received.saturating_add(1);
                }
                let is_place_feed = is_place_feed_carried_kind(kind);
                GatewayCarrierOutcome::DeliverDownlink {
                    geohash: canonical,
                    is_place_feed,
                    should_inject: newly_seen || is_place_feed,
                }
            }
            bitchat_wire::NostrCarrierDirection::ToBridge
            | bitchat_wire::NostrCarrierDirection::FromBridge => GatewayCarrierOutcome::Rejected,
        }
    }

    /// Records the result of attempting to immediately publish an accepted uplink. If publishing
    /// failed, queues the uplink for retry when relays reconnect.
    pub fn record_uplink_publish_result(
        &mut self,
        depositor: String,
        scope: String,
        event_id: String,
        created_at_secs: i64,
        event_json: String,
        published: bool,
    ) {
        if published {
            self.relay.mark_published(event_id);
        } else if self.enabled {
            // Disabling clears the queue; a result that arrives afterwards must not refill it.
            self.relay.enqueue_uplink(QueuedUplinkItem {
                depositor,
                scope,
                event_id,
                created_at_secs,
                event_json,
            });
        }
    }

    /// Directed carrier relay gate for `TO_GATEWAY` packets addressed to another peer (NOT gated
    /// on `enabled`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_directed_carrier_for_relay<F>(
        &mut self,
        direction: bitchat_wire::NostrCarrierDirection,
        carrier_geohash: &str,
        event_id: &str,
        kind: u32,
        created_at_secs: i64,
        content: &str,
        tags: &[Vec<String>],
        now_ms: u64,
        verify_sig: F,
    ) -> bool
    where
        F: FnOnce() -> bool,
    {
        if direction != bitchat_wire::NostrCarrierDirection::ToGateway {
            return false;
        }
        let Some(canonical) = canonicalize_geohash(carrier_geohash, CARRIER_MAX_GEOHASH_LEN) else {
            return false;
        };
        if canonical != carrier_geohash {
            return false;
        }
        if !validate_gateway_event_structure(
            kind,
            content,
            tags,
            &canonical,
            created_at_secs,
            now_ms,
            false,
        ) {
            return false;
        }
        self.relay
            .admit_directed_relay_with_verifier(event_id.to_owned(), true, now_ms, verify_sig)
    }

    /// Enqueues an inbound relay event for `FROM_GATEWAY` broadcast onto the mesh.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_relay_downlink<F>(
        &mut self,
        geohash: &str,
        event_id: &str,
        kind: u32,
        created_at_secs: i64,
        content: &str,
        tags: &[Vec<String>],
        event_json: &str,
        live_location_token: Option<i64>,
        now_ms: u64,
        verify_sig: F,
    ) -> bool
    where
        F: FnOnce() -> bool,
    {
        if !self.enabled {
            return false;
        }
        let Some(canonical) = canonicalize_geohash(geohash, CARRIER_MAX_GEOHASH_LEN) else {
            return false;
        };
        if !validate_gateway_event_structure(
            kind,
            content,
            tags,
            &canonical,
            created_at_secs,
            now_ms,
            true,
        ) {
            return false;
        }
        if self.relay.is_already_handled_for_downlink(event_id, false) {
            return false;
        }
        if !self.relay.allow_signature_attempt(now_ms) || !verify_sig() {
            return false;
        }
        self.relay.enqueue_downlink(PendingDownlinkItem {
            scope: canonical,
            event_id: event_id.to_owned(),
            created_at_secs,
            event_json: event_json.to_owned(),
            allow_published_event: false,
            live_location_token,
            radio_message_id_hint: None,
        })
    }

    pub fn drain_due_downlinks(&mut self, now_ms: u64) -> DownlinkDrainBatch {
        self.relay.drain_due_downlinks(now_ms)
    }

    pub fn pop_next_downlink(&mut self, now_ms: u64) -> Option<PendingDownlinkItem> {
        self.relay.pop_next_downlink(now_ms)
    }

    pub fn next_downlink_drain_delay_ms(&mut self, now_ms: u64) -> Option<u64> {
        self.relay.next_downlink_drain_delay_ms(now_ms)
    }

    pub fn mark_downlink_emitted(&mut self, event_id: String, now_ms: u64) {
        self.relay.record_downlink_emitted(event_id, now_ms);
        self.counters.downlinks_sent = self.counters.downlinks_sent.saturating_add(1);
    }

    pub fn mark_published(&mut self, event_id: String) -> bool {
        self.relay.mark_published(event_id)
    }

    pub fn drain_queued_uplinks(&mut self, now_ms: u64) -> Vec<QueuedUplinkItem> {
        if !self.enabled {
            return Vec::new();
        }
        self.relay.take_fresh_queued_uplinks_for_drain(now_ms)
    }

    pub fn mark_uplink_sent(&mut self, event_id: String) {
        self.relay.mark_published(event_id);
        self.counters.uplinks_sent = self.counters.uplinks_sent.saturating_add(1);
    }

    pub fn has_seen_outbound_event(&self, event_id: &str) -> bool {
        self.relay.has_mesh_broadcast(event_id) || self.relay.has_published(event_id)
    }
}

/// Phase 1 preflight result for an inbound `#r` rendezvous relay event (before identity/blocklist lookups).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeRendezvousPreflight {
    Rejected,
    Verified {
        cell: String,
        classified: BridgeClassifiedEvent,
    },
}

/// Final admission decision for an inbound `#r` rendezvous relay event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeRendezvousAdmission {
    Rejected,
    /// Verified event signed by our own bridge identity for `cell`; already marked published.
    OwnEvent {
        cell: String,
    },
    /// Verified `kind 20001` presence heartbeat; participant already recorded in timeline state.
    Presence {
        cell: String,
        pubkey: String,
    },
    /// Verified `kind 20000` bridged `#mesh` message ready for optional local injection + downlink fanout.
    Message {
        cell: String,
        message: InboundBridgeMessage,
        radio_already_observed: bool,
    },
}

/// Outcome of admitting an inbound mesh carrier on [`BridgeSessionState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeCarrierOutcome {
    Rejected,
    AcceptedUplink {
        cell: String,
        classified: BridgeClassifiedEvent,
        should_publish_now: bool,
        queued_for_later: bool,
    },
    DeliverDownlink {
        cell: String,
        classified: BridgeClassifiedEvent,
        should_inject_message: bool,
    },
}

/// Counters snapshot for [`BridgeSessionState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BridgeCounters {
    pub uplinks_sent: u64,
    pub uplinks_accepted: u64,
    pub downlinks_sent: u64,
    pub downlinks_received: u64,
    pub rendezvous_injected: u64,
}

/// Sans-I/O Mesh Bridge session state machine unifying `CarrierRelayState`,
/// `BridgeTimelineTracker`, `BridgeOutboundPolicy`, verified-first uplink admission, and
/// directed carrier relay verification.
#[derive(Debug, Clone)]
pub struct BridgeSessionState {
    relay: CarrierRelayState,
    timeline: BridgeTimelineTracker,
    enabled: bool,
    nearby_only: bool,
    counters: BridgeCounters,
}

impl Default for BridgeSessionState {
    fn default() -> Self {
        Self::new()
    }
}

impl BridgeSessionState {
    pub fn new() -> Self {
        Self {
            relay: CarrierRelayState::new(CarrierRelayConfig::bridge_default()),
            timeline: BridgeTimelineTracker::new(),
            enabled: false,
            nearby_only: false,
            counters: BridgeCounters::default(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Whether the user opted out of publishing. Survives `set_enabled`, so toggling the bridge
    /// never silently resumes publication; only [`Self::wipe`] resets it.
    pub fn is_nearby_only(&self) -> bool {
        self.nearby_only
    }

    pub fn outbound_policy(&self) -> BridgeOutboundPolicy {
        BridgeOutboundPolicy::capture(self.enabled, self.nearby_only)
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        if self.enabled == enabled {
            return;
        }
        self.enabled = enabled;
        if !enabled {
            self.relay.clear_queues_and_rate_state();
            self.timeline.clear_on_disable();
        }
    }

    pub fn set_nearby_only(&mut self, nearby_only: bool) {
        self.nearby_only = nearby_only;
    }

    pub fn counters(&self) -> BridgeCounters {
        self.counters
    }

    pub fn queued_uplink_count(&self) -> usize {
        self.relay.queued_uplink_count()
    }

    pub fn pending_downlink_count(&self) -> usize {
        self.relay.pending_downlink_count()
    }

    pub fn wipe(&mut self) {
        self.enabled = false;
        self.nearby_only = false;
        self.relay.reset_all();
        self.timeline.reset_all();
        self.counters = BridgeCounters::default();
    }

    /// Evaluates an inbound `TO_BRIDGE` or `FROM_BRIDGE` carrier with verified-first Schnorr
    /// enforcement (forged signatures NEVER charge depositor or signer quotas).
    #[allow(clippy::too_many_arguments)]
    pub fn admit_mesh_carrier<F>(
        &mut self,
        direction: bitchat_wire::NostrCarrierDirection,
        carrier_cell: &str,
        event_id: &str,
        pubkey: &str,
        kind: u32,
        created_at_secs: i64,
        content: &str,
        tags: &[Vec<String>],
        event_json: &str,
        from_peer_id: &str,
        directed_to_us: bool,
        relays_connected: bool,
        sender_is_blocked: bool,
        now_ms: u64,
        verify_sig: F,
    ) -> BridgeCarrierOutcome
    where
        F: FnOnce() -> bool,
    {
        let Some(canonical_cell) = canonicalize_bridge_cell(carrier_cell) else {
            return BridgeCarrierOutcome::Rejected;
        };
        if canonical_cell != carrier_cell {
            return BridgeCarrierOutcome::Rejected;
        }
        let classified = classify_bridge_event(
            event_id,
            pubkey,
            kind,
            created_at_secs,
            content,
            tags,
            &canonical_cell,
            now_ms,
        );
        if matches!(classified, BridgeClassifiedEvent::Invalid) {
            return BridgeCarrierOutcome::Rejected;
        }

        match direction {
            bitchat_wire::NostrCarrierDirection::ToBridge => {
                if !self.enabled || !directed_to_us {
                    return BridgeCarrierOutcome::Rejected;
                }
                let admission = self.relay.admit_uplink_with_verifier(
                    from_peer_id,
                    event_id,
                    true,
                    now_ms,
                    verify_sig,
                );
                if !admission.is_accepted() {
                    return BridgeCarrierOutcome::Rejected;
                }
                let queued_for_later = if relays_connected {
                    false
                } else {
                    self.relay.enqueue_uplink(QueuedUplinkItem {
                        depositor: from_peer_id.to_owned(),
                        scope: canonical_cell.clone(),
                        event_id: event_id.to_owned(),
                        created_at_secs,
                        event_json: event_json.to_owned(),
                    })
                };
                if !relays_connected && !queued_for_later {
                    return BridgeCarrierOutcome::Rejected;
                }
                self.counters.uplinks_accepted = self.counters.uplinks_accepted.saturating_add(1);
                BridgeCarrierOutcome::AcceptedUplink {
                    cell: canonical_cell,
                    classified,
                    should_publish_now: relays_connected,
                    queued_for_later,
                }
            }
            bitchat_wire::NostrCarrierDirection::FromBridge => {
                if directed_to_us {
                    return BridgeCarrierOutcome::Rejected;
                }
                if !self.relay.allow_signature_attempt(now_ms) || !verify_sig() {
                    return BridgeCarrierOutcome::Rejected;
                }
                // Check publishedEventIds AFTER Schnorr verification so an attacker reusing a
                // known published event ID with bogus content/signature cannot be relayed.
                if self.relay.has_published(event_id) {
                    return BridgeCarrierOutcome::DeliverDownlink {
                        cell: canonical_cell,
                        classified,
                        should_inject_message: false,
                    };
                }
                let first_mesh_arrival = self.relay.mark_mesh_broadcast(event_id.to_owned());
                if !first_mesh_arrival {
                    return BridgeCarrierOutcome::DeliverDownlink {
                        cell: canonical_cell,
                        classified,
                        should_inject_message: false,
                    };
                }
                let should_inject_message = self.evaluate_verified_downlink(
                    event_id,
                    pubkey,
                    &classified,
                    sender_is_blocked,
                    now_ms,
                );
                BridgeCarrierOutcome::DeliverDownlink {
                    cell: canonical_cell,
                    classified,
                    should_inject_message,
                }
            }
            bitchat_wire::NostrCarrierDirection::ToGateway
            | bitchat_wire::NostrCarrierDirection::FromGateway => BridgeCarrierOutcome::Rejected,
        }
    }

    fn evaluate_verified_downlink(
        &mut self,
        event_id: &str,
        pubkey: &str,
        classified: &BridgeClassifiedEvent,
        sender_is_blocked: bool,
        now_ms: u64,
    ) -> bool {
        if !self.timeline.mark_received_event(event_id.to_owned()) {
            return false;
        }
        if sender_is_blocked {
            return false;
        }
        if !self.timeline.allow_inbound(pubkey, now_ms) {
            return false;
        }
        matches!(classified, BridgeClassifiedEvent::Message(_))
    }

    /// Directed carrier relay gate for `TO_BRIDGE` packets addressed to another peer (NOT gated
    /// on `enabled`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_directed_carrier_for_relay<F>(
        &mut self,
        direction: bitchat_wire::NostrCarrierDirection,
        carrier_cell: &str,
        event_id: &str,
        pubkey: &str,
        kind: u32,
        created_at_secs: i64,
        content: &str,
        tags: &[Vec<String>],
        now_ms: u64,
        verify_sig: F,
    ) -> bool
    where
        F: FnOnce() -> bool,
    {
        if direction != bitchat_wire::NostrCarrierDirection::ToBridge {
            return false;
        }
        let Some(canonical_cell) = canonicalize_bridge_cell(carrier_cell) else {
            return false;
        };
        if canonical_cell != carrier_cell {
            return false;
        }
        let classified = classify_bridge_event(
            event_id,
            pubkey,
            kind,
            created_at_secs,
            content,
            tags,
            &canonical_cell,
            now_ms,
        );
        if matches!(classified, BridgeClassifiedEvent::Invalid) {
            return false;
        }
        self.relay
            .admit_directed_relay_with_verifier(event_id.to_owned(), true, now_ms, verify_sig)
    }

    pub fn on_authenticated_radio_message(&mut self, stable_message_id: String) -> Vec<String> {
        self.relay
            .remove_pending_downlinks_by_radio_hint(&stable_message_id);
        self.timeline
            .on_authenticated_radio_message(stable_message_id)
    }

    pub fn record_uplink_publish_result(
        &mut self,
        depositor: String,
        scope: String,
        event_id: String,
        created_at_secs: i64,
        event_json: String,
        published: bool,
    ) {
        if published {
            self.relay.mark_published(event_id);
        } else if self.enabled {
            // Disabling clears the queue; a result that arrives afterwards must not refill it.
            self.relay.enqueue_uplink(QueuedUplinkItem {
                depositor,
                scope,
                event_id,
                created_at_secs,
                event_json,
            });
        }
    }

    pub fn clear_pending_downlinks(&mut self) {
        self.relay.clear_pending_downlinks();
    }

    pub fn mark_published(&mut self, event_id: String) -> bool {
        self.relay.mark_published(event_id)
    }

    pub fn has_published(&self, event_id: &str) -> bool {
        self.relay.has_published(event_id)
    }

    pub fn mark_uplink_sent(&mut self, event_id: String) {
        self.relay.mark_published(event_id.clone());
        self.timeline.mark_injected_event(event_id);
        self.counters.uplinks_sent = self.counters.uplinks_sent.saturating_add(1);
    }

    pub fn mark_injected_event(&mut self, event_id: String) -> bool {
        self.timeline.mark_injected_event(event_id)
    }

    pub fn mark_received_event(&mut self, event_id: String) -> bool {
        self.timeline.mark_received_event(event_id)
    }

    pub fn allow_inbound(&mut self, signer_pubkey: &str, now_ms: u64) -> bool {
        self.timeline.allow_inbound(signer_pubkey, now_ms)
    }

    pub fn allow_signature_attempt(&mut self, now_ms: u64) -> bool {
        self.relay.allow_signature_attempt(now_ms)
    }

    pub fn has_observed_radio_message(&self, stable_message_id: &str) -> bool {
        self.timeline.has_observed_radio_message(stable_message_id)
    }

    pub fn record_radio_alias(
        &mut self,
        event_id: String,
        radio_message_id: String,
    ) -> Vec<String> {
        self.timeline.record_radio_alias(event_id, radio_message_id)
    }

    pub fn evict_radio_aliases(&mut self, dead_event_ids: &[String]) {
        self.timeline.evict_radio_aliases(dead_event_ids);
    }

    pub fn record_participant(&mut self, pubkey: String, nickname: Option<String>, now_ms: u64) {
        self.timeline.record_participant(pubkey, nickname, now_ms);
    }

    pub fn next_participant_prune_delay_ms(&self, now_ms: u64) -> Option<u64> {
        self.timeline.next_participant_prune_delay_ms(now_ms)
    }

    pub fn increment_rendezvous_injected(&mut self) {
        self.counters.rendezvous_injected = self.counters.rendezvous_injected.saturating_add(1);
    }

    pub fn increment_downlinks_received(&mut self) {
        self.counters.downlinks_received = self.counters.downlinks_received.saturating_add(1);
    }

    pub fn enqueue_downlink(&mut self, item: PendingDownlinkItem) -> bool {
        self.relay.enqueue_downlink(item)
    }

    pub fn pop_next_downlink(&mut self, now_ms: u64) -> Option<PendingDownlinkItem> {
        self.relay.pop_next_downlink(now_ms)
    }

    pub fn next_downlink_drain_delay_ms(&mut self, now_ms: u64) -> Option<u64> {
        self.relay.next_downlink_drain_delay_ms(now_ms)
    }

    pub fn remove_pending_downlinks_by_radio_hint(&mut self, stable_message_id: &str) {
        self.relay
            .remove_pending_downlinks_by_radio_hint(stable_message_id);
    }

    pub fn drain_due_downlinks(&mut self, now_ms: u64) -> DownlinkDrainBatch {
        self.relay.drain_due_downlinks(now_ms)
    }

    pub fn mark_downlink_emitted(&mut self, event_id: String, now_ms: u64) {
        self.relay.record_downlink_emitted(event_id, now_ms);
        self.counters.downlinks_sent = self.counters.downlinks_sent.saturating_add(1);
    }

    pub fn drain_queued_uplinks(&mut self, now_ms: u64) -> Vec<QueuedUplinkItem> {
        if !self.enabled {
            return Vec::new();
        }
        self.relay.take_fresh_queued_uplinks_for_drain(now_ms)
    }

    pub fn sorted_participants(&self) -> Vec<BridgedParticipant> {
        self.timeline.sorted_participants()
    }

    pub fn prune_participants(&mut self, now_ms: u64) -> bool {
        self.timeline.prune_participants(now_ms)
    }

    pub fn remove_participant(&mut self, pubkey_hex: &str) -> bool {
        self.timeline.remove_participant(pubkey_hex)
    }

    /// Phase 1 of rendezvous `#r` relay admission: checks enabled, first `["r", cell]` tag in
    /// `subscribed_cells`, `!has_published`, structural/freshness `classify_bridge_event`,
    /// signature rate bucket, and caller-supplied Schnorr verifier `verify_sig`.
    ///
    /// Crucially, `verify_sig` runs BEFORE any identity derivation or blocklist callback so
    /// forged events never trigger key derivation or poison dedup/rate state.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_rendezvous_event<F>(
        &mut self,
        event_id: &str,
        pubkey: &str,
        kind: u32,
        created_at_secs: i64,
        content: &str,
        tags: &[Vec<String>],
        subscribed_cells: &[String],
        now_ms: u64,
        already_verified: bool,
        verify_sig: F,
    ) -> BridgeRendezvousPreflight
    where
        F: FnOnce() -> bool,
    {
        if !self.enabled {
            return BridgeRendezvousPreflight::Rejected;
        }
        let Some(cell) = tags
            .iter()
            .find(|t| t.len() >= 2 && t[0] == "r")
            .map(|t| t[1].as_str())
        else {
            return BridgeRendezvousPreflight::Rejected;
        };
        if !subscribed_cells.iter().any(|c| c == cell) || self.relay.has_published(event_id) {
            return BridgeRendezvousPreflight::Rejected;
        }
        let classified = classify_bridge_event(
            event_id,
            pubkey,
            kind,
            created_at_secs,
            content,
            tags,
            cell,
            now_ms,
        );
        if matches!(classified, BridgeClassifiedEvent::Invalid) {
            return BridgeRendezvousPreflight::Rejected;
        }
        if !already_verified && (!self.relay.allow_signature_attempt(now_ms) || !verify_sig()) {
            return BridgeRendezvousPreflight::Rejected;
        }
        BridgeRendezvousPreflight::Verified {
            cell: cell.to_owned(),
            classified,
        }
    }

    /// Phase 2 of rendezvous `#r` relay admission after Schnorr verification has succeeded.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_verified_rendezvous_event(
        &mut self,
        event_id: &str,
        pubkey: &str,
        cell: String,
        classified: BridgeClassifiedEvent,
        is_own_event: bool,
        is_sender_blocked: bool,
        now_ms: u64,
    ) -> BridgeRendezvousAdmission {
        if is_own_event {
            self.relay.mark_published(event_id.to_owned());
            return BridgeRendezvousAdmission::OwnEvent { cell };
        }
        if is_sender_blocked {
            return BridgeRendezvousAdmission::Rejected;
        }
        if !self.timeline.mark_received_event(event_id.to_owned())
            || !self.timeline.allow_inbound(pubkey, now_ms)
        {
            return BridgeRendezvousAdmission::Rejected;
        }
        match classified {
            BridgeClassifiedEvent::Invalid => BridgeRendezvousAdmission::Rejected,
            BridgeClassifiedEvent::Presence => {
                self.timeline
                    .record_participant(pubkey.to_owned(), None, now_ms);
                BridgeRendezvousAdmission::Presence {
                    cell,
                    pubkey: pubkey.to_owned(),
                }
            }
            BridgeClassifiedEvent::Message(message) => {
                let radio_already_observed = message
                    .radio_message_id_hint
                    .as_deref()
                    .is_some_and(|hint| self.timeline.has_observed_radio_message(hint));
                BridgeRendezvousAdmission::Message {
                    cell,
                    message,
                    radio_already_observed,
                }
            }
        }
    }

    /// Single-call rendezvous `#r` relay admission composing [`Self::verify_rendezvous_event`]
    /// and [`Self::admit_verified_rendezvous_event`]. `is_own_event` and `is_sender_blocked` are
    /// NEVER evaluated for unverified/forged events.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_rendezvous_event<V, O, B>(
        &mut self,
        event_id: &str,
        pubkey: &str,
        kind: u32,
        created_at_secs: i64,
        content: &str,
        tags: &[Vec<String>],
        subscribed_cells: &[String],
        now_ms: u64,
        verify_sig: V,
        is_own_event: O,
        is_sender_blocked: B,
    ) -> BridgeRendezvousAdmission
    where
        V: FnOnce() -> bool,
        O: FnOnce(&str, &str) -> bool,
        B: FnOnce(&str) -> bool,
    {
        match self.verify_rendezvous_event(
            event_id,
            pubkey,
            kind,
            created_at_secs,
            content,
            tags,
            subscribed_cells,
            now_ms,
            false,
            verify_sig,
        ) {
            BridgeRendezvousPreflight::Rejected => BridgeRendezvousAdmission::Rejected,
            BridgeRendezvousPreflight::Verified { cell, classified } => {
                let own = is_own_event(pubkey, &cell);
                let blocked = !own && is_sender_blocked(pubkey);
                self.admit_verified_rendezvous_event(
                    event_id, pubkey, cell, classified, own, blocked, now_ms,
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_outbound_policy_enforces_snapshot_and_live_opt_out() {
        let denied_off = BridgeOutboundPolicy::capture(false, false);
        let denied_nearby = BridgeOutboundPolicy::capture(true, true);
        let allowed = BridgeOutboundPolicy::capture(true, false);

        assert!(allowed.permits_publication(allowed));
        assert!(!denied_off.permits_publication(allowed));
        assert!(!denied_nearby.permits_publication(allowed));
        assert!(!allowed.permits_publication(denied_off));
        assert!(!allowed.permits_publication(denied_nearby));
    }

    #[test]
    fn carrier_relay_loop_suppression_and_rate_pacing() {
        let mut relay = CarrierRelayState::new(CarrierRelayConfig {
            max_queued_uplinks: 3,
            max_queued_uplinks_per_depositor: 2,
            uplink_events_per_minute_per_depositor: 2,
            downlink_events_per_minute: 2,
            max_pending_downlinks: 3,
            max_event_age_ms: CARRIER_MAX_EVENT_AGE_MS,
            max_tracked_event_ids: 16,
            signature_attempts_per_minute: 10,
        });

        // Rule 1: mesh broadcast suppresses uplink & downlink
        assert!(relay.mark_mesh_broadcast("ev1".into()));
        assert!(relay.is_already_handled_for_uplink("ev1"));
        assert!(relay.is_already_handled_for_downlink("ev1", true));

        // Rule 2: published suppresses downlink unless allow_published_event=true
        assert!(relay.mark_published("ev2".into()));
        assert!(relay.is_already_handled_for_downlink("ev2", false));
        assert!(!relay.is_already_handled_for_downlink("ev2", true));

        // Rule 3: downlink pacing + mark after emit
        for id in ["d1", "d2", "d3"] {
            assert!(relay.enqueue_downlink(PendingDownlinkItem {
                scope: "9q8yyk".into(),
                event_id: id.into(),
                created_at_secs: 1_700_000_000,
                event_json: "{}".into(),
                allow_published_event: false,
                live_location_token: None,
                radio_message_id_hint: None,
            }));
        }
        let first = relay.pop_next_downlink(1_000).unwrap();
        assert_eq!(first.event_id, "d1");
        relay.record_downlink_emitted(first.event_id, 1_000);
        let second = relay.pop_next_downlink(2_000).unwrap();
        assert_eq!(second.event_id, "d2");
        relay.record_downlink_emitted(second.event_id, 2_000);
        // Budget exhausted for current 60s window
        assert!(relay.pop_next_downlink(3_000).is_none());
        let delay = relay.next_downlink_drain_delay_ms(3_000).unwrap();
        assert_eq!(delay, 58_000);
        // After 60s window elapses, d3 pops
        let third = relay.pop_next_downlink(62_000).unwrap();
        assert_eq!(third.event_id, "d3");
    }

    #[test]
    fn bridge_classify_and_radio_wins_alias_eviction() {
        let now_ms = 1_700_000_000_000u64;
        let tags = vec![
            vec!["r".into(), "9q8yyk".into()],
            vec!["n".into(), "alice".into()],
            vec![
                "m".into(),
                "hint".into(),
                "0011223344556677".into(),
                "1700000000000".into(),
            ],
        ];
        let classified = classify_bridge_event(
            "ev-abc",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            NOSTR_KIND_EPHEMERAL_EVENT,
            1_700_000_000,
            "hello mesh",
            &tags,
            "9q8yyk",
            now_ms,
        );
        let BridgeClassifiedEvent::Message(msg) = classified else {
            panic!("expected classified message");
        };
        assert_eq!(msg.sender_nickname, "alice#cdef");
        let hint = msg.radio_message_id_hint.clone().unwrap();
        assert_eq!(
            hint,
            mesh_message_stable_id("0011223344556677", 1_700_000_000_000, "hello mesh")
        );

        let mut tracker = BridgeTimelineTracker::new();
        tracker.record_radio_alias(msg.message_id.clone(), hint.clone());
        let evicted = tracker.on_authenticated_radio_message(hint.clone());
        assert_eq!(evicted, vec!["ev-abc".to_string()]);
        assert!(tracker.has_observed_radio_message(&hint));
    }

    #[test]
    fn gateway_structure_and_nip40_expiration() {
        let now_ms = 1_700_000_000_000u64;
        let valid_tags = vec![
            vec!["g".into(), "9q8yyk".into()],
            vec!["expiration".into(), "1700003600".into()],
        ];
        // Place feed note 10 hours old: valid on downlink, stale on uplink
        assert!(validate_gateway_event_structure(
            NOSTR_KIND_TEXT_NOTE,
            "trail clear",
            &valid_tags,
            "9q8yyk",
            1_700_000_000 - 10 * 3600,
            now_ms,
            true,
        ));
        assert!(!validate_gateway_event_structure(
            NOSTR_KIND_TEXT_NOTE,
            "trail clear",
            &valid_tags,
            "9q8yyk",
            1_700_000_000 - 10 * 3600,
            now_ms,
            false,
        ));
        // Expired NIP-40 rejected even if created_at is right now
        let expired_tags = vec![
            vec!["g".into(), "9q8yyk".into()],
            vec!["expiration".into(), "1700000000".into()],
        ];
        assert!(!validate_gateway_event_structure(
            NOSTR_KIND_TEXT_NOTE,
            "expired",
            &expired_tags,
            "9q8yyk",
            1_700_000_000,
            now_ms,
            true,
        ));
    }

    #[test]
    fn gateway_and_bridge_sessions_verify_before_quota_and_fanout_to_offline_island() {
        let now_ms = 1_700_000_000_000u64;
        let now_secs = 1_700_000_000i64;
        let mut gw = GatewaySessionState::new();
        gw.set_enabled(true);

        // 1. 25 forged TO_GATEWAY uplinks claiming depositor "victim" MUST NOT exhaust victim's 10/min quota!
        for i in 0..25u32 {
            let outcome = gw.admit_mesh_carrier(
                bitchat_wire::NostrCarrierDirection::ToGateway,
                "9q8yyk",
                &format!("forged-{i}"),
                NOSTR_KIND_EPHEMERAL_EVENT,
                now_secs,
                "spoof",
                &[vec!["g".into(), "9q8yyk".into()]],
                "{}",
                "victim",
                true,
                true,
                now_ms + u64::from(i),
                || false,
            );
            assert_eq!(outcome, GatewayCarrierOutcome::Rejected);
        }

        // 2. Real valid kind-5 NIP-09 deletion from "victim" MUST still be accepted & fanout to offline island!
        let outcome = gw.admit_mesh_carrier(
            bitchat_wire::NostrCarrierDirection::ToGateway,
            "9q8yyk",
            "real-del-1",
            NOSTR_KIND_DELETION,
            now_secs,
            "",
            &[
                vec!["g".into(), "9q8yyk".into()],
                vec!["e".into(), "a".repeat(64)],
            ],
            "{\"id\":\"real-del-1\"}",
            "victim",
            true,
            true,
            now_ms + 100,
            || true,
        );
        assert_eq!(
            outcome,
            GatewayCarrierOutcome::AcceptedUplink {
                geohash: "9q8yyk".into(),
                is_place_feed: true,
                should_publish_now: true,
                queued_for_later: false,
                offline_island_fanout_enqueued: true,
            }
        );
        assert_eq!(gw.pending_downlink_count(), 1);
        assert_eq!(gw.counters().uplinks_accepted, 1);

        // 3. Bridge session rejects forged uplinks before charging quota, accepts valid downlink + radio-wins eviction
        let mut br = BridgeSessionState::new();
        let tags = vec![
            vec!["r".into(), "9q8yyk".into()],
            vec!["n".into(), "alice".into()],
            vec![
                "m".into(),
                "1".into(),
                "0011223344556677".into(),
                now_ms.to_string(),
            ],
        ];
        let br_down = br.admit_mesh_carrier(
            bitchat_wire::NostrCarrierDirection::FromBridge,
            "9q8yyk",
            "br-ev-1",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            NOSTR_KIND_EPHEMERAL_EVENT,
            now_secs,
            "hello bridged mesh",
            &tags,
            "{}",
            "peer1",
            false,
            false,
            false,
            now_ms,
            || true,
        );
        match br_down {
            BridgeCarrierOutcome::DeliverDownlink {
                should_inject_message,
                classified: BridgeClassifiedEvent::Message(msg),
                ..
            } => {
                assert!(should_inject_message);
                assert_eq!(br.counters().rendezvous_injected, 0);
                br.increment_downlinks_received();
                assert!(br.mark_injected_event(msg.message_id.clone()));
                if let Some(hint) = msg.radio_message_id_hint {
                    br.record_radio_alias(msg.message_id, hint);
                }
                br.record_participant(msg.sender_pubkey, msg.participant_nickname, now_ms);
            }
            other => panic!("expected DeliverDownlink(Message), got {other:?}"),
        }
        assert_eq!(br.counters().downlinks_received, 1);
        assert_eq!(br.counters().rendezvous_injected, 0);
        let expected_hint =
            mesh_message_stable_id("0011223344556677", now_ms, "hello bridged mesh");
        assert_eq!(
            br.on_authenticated_radio_message(expected_hint),
            vec!["br-ev-1".to_owned()]
        );
    }

    #[test]
    fn signer_over_its_limit_does_not_consume_the_shared_inbound_budget() {
        let mut tracker = BridgeTimelineTracker::new();
        for i in 0..(BRIDGE_INBOUND_EVENTS_PER_MINUTE * 3) {
            let admitted = tracker.allow_inbound("flooder", 1_000);
            assert_eq!(admitted, i < BRIDGE_INBOUND_EVENTS_PER_MINUTE_PER_SIGNER);
        }
        assert!(tracker.allow_inbound("honest", 1_001));

        // The shared budget still caps many signers, and a refusal there charges no signer.
        let mut tracker = BridgeTimelineTracker::new();
        for i in 0..BRIDGE_INBOUND_EVENTS_PER_MINUTE {
            assert!(tracker.allow_inbound(&format!("signer-{i}"), 1_000));
        }
        assert!(!tracker.allow_inbound("late", 1_000));
        assert!(!tracker
            .per_signer_inbound_rate
            .events_by_key
            .contains_key("late"));
        assert!(tracker.allow_inbound("late", 1_001 + RATE_WINDOW_MS));
    }

    #[test]
    fn nearby_only_survives_toggling_until_wipe() {
        let mut br = BridgeSessionState::new();
        br.set_enabled(true);
        br.set_nearby_only(true);
        br.set_enabled(false);
        br.set_enabled(true);
        assert!(br.is_nearby_only());
        assert!(!br
            .outbound_policy()
            .permits_publication(br.outbound_policy()));
        br.wipe();
        assert!(!br.is_nearby_only());
    }

    #[test]
    fn failed_uplinks_requeue_once_while_enabled_and_expire_in_the_queue() {
        let created = 1_700_000_000i64;
        let now_ms = 1_700_000_000_000u64;
        let stale_ms = now_ms + CARRIER_MAX_EVENT_AGE_MS + 1;
        let mut gw = GatewaySessionState::new();
        let mut br = BridgeSessionState::new();
        gw.set_enabled(true);
        br.set_enabled(true);

        macro_rules! check {
            ($session:expr) => {{
                let s = &mut $session;
                for _ in 0..2 {
                    s.record_uplink_publish_result(
                        "dep".into(),
                        "9q8yyk".into(),
                        "ev".into(),
                        created,
                        "{}".into(),
                        false,
                    );
                }
                assert_eq!(s.queued_uplink_count(), 1);
                // Still fresh at the exact limit, then requeued by another failure.
                assert_eq!(s.drain_queued_uplinks(stale_ms - 1).len(), 1);
                s.record_uplink_publish_result(
                    "dep".into(),
                    "9q8yyk".into(),
                    "ev".into(),
                    created,
                    "{}".into(),
                    false,
                );
                assert!(s.drain_queued_uplinks(stale_ms).is_empty());
                assert_eq!(s.queued_uplink_count(), 0);

                // A published event is never queued again.
                s.record_uplink_publish_result(
                    "dep".into(),
                    "9q8yyk".into(),
                    "ok".into(),
                    created,
                    "{}".into(),
                    true,
                );
                s.record_uplink_publish_result(
                    "dep".into(),
                    "9q8yyk".into(),
                    "ok".into(),
                    created,
                    "{}".into(),
                    false,
                );
                assert_eq!(s.queued_uplink_count(), 0);

                // A result that arrives after opting out must not refill the queue.
                s.set_enabled(false);
                s.record_uplink_publish_result(
                    "dep".into(),
                    "9q8yyk".into(),
                    "late".into(),
                    created,
                    "{}".into(),
                    false,
                );
                assert_eq!(s.queued_uplink_count(), 0);
            }};
        }
        check!(gw);
        check!(br);
    }

    const CELL: &str = "9q8yyk";
    const NOW_MS: u64 = 1_700_000_000_000;
    const NOW_SECS: i64 = 1_700_000_000;

    fn tag(name: &str) -> Vec<Vec<String>> {
        vec![vec![name.into(), CELL.into()]]
    }

    #[test]
    fn gateway_downlinks_verify_dedupe_pace_and_count() {
        use bitchat_wire::NostrCarrierDirection as Dir;
        let mut gw = GatewaySessionState::new();
        let relay_event = |gw: &mut GatewaySessionState, id: &str, cell: &str, valid: bool| {
            gw.enqueue_relay_downlink(
                cell,
                id,
                NOSTR_KIND_EPHEMERAL_EVENT,
                NOW_SECS,
                "hi",
                &tag("g"),
                "{}",
                Some(7),
                NOW_MS,
                || valid,
            )
        };
        assert!(!relay_event(&mut gw, "a", CELL, true), "disabled");
        gw.set_enabled(true);
        assert!(gw.is_enabled());
        assert!(!relay_event(&mut gw, "a", "not a cell", true));
        assert!(!relay_event(&mut gw, "a", "9q8yym", true), "tag mismatch");
        assert!(!relay_event(&mut gw, "a", CELL, false), "bad signature");
        assert!(relay_event(&mut gw, "a", CELL, true));
        assert!(!relay_event(&mut gw, "a", CELL, true), "already pending");

        let batch = gw.drain_due_downlinks(NOW_MS);
        assert_eq!(batch.ready.len(), 1);
        assert_eq!(batch.ready[0].live_location_token, Some(7));
        gw.mark_downlink_emitted("a".into(), NOW_MS);
        // Re-emitting a relay event does not make it one of our own outbound events.
        assert!(!gw.has_seen_outbound_event("a"));
        assert!(!relay_event(&mut gw, "a", CELL, true), "already sent");
        assert!(gw.pop_next_downlink(NOW_MS).is_none());
        assert_eq!(gw.next_downlink_drain_delay_ms(NOW_MS), None);

        // Passive mesh downlinks are verified even while the gateway is off.
        gw.set_enabled(false);
        let receive = |gw: &mut GatewaySessionState, dir, directed, valid| {
            gw.admit_mesh_carrier(
                dir,
                CELL,
                "b",
                NOSTR_KIND_EPHEMERAL_EVENT,
                NOW_SECS,
                "hi",
                &tag("g"),
                "{}",
                "peer",
                directed,
                true,
                NOW_MS,
                || valid,
            )
        };
        let rejected = GatewayCarrierOutcome::Rejected;
        assert_eq!(receive(&mut gw, Dir::FromGateway, true, true), rejected);
        assert_eq!(receive(&mut gw, Dir::FromGateway, false, false), rejected);
        assert_eq!(receive(&mut gw, Dir::FromBridge, false, true), rejected);
        assert_eq!(receive(&mut gw, Dir::ToGateway, true, true), rejected);
        for first in [true, false] {
            assert_eq!(
                receive(&mut gw, Dir::FromGateway, false, true),
                GatewayCarrierOutcome::DeliverDownlink {
                    geohash: CELL.into(),
                    is_place_feed: false,
                    should_inject: first,
                }
            );
        }
        gw.mark_uplink_sent("c".into());
        assert!(gw.has_seen_outbound_event("b") && gw.has_seen_outbound_event("c"));
        assert!(!gw.mark_published("c".into()));
        let counters = gw.counters();
        assert_eq!(
            (
                counters.uplinks_sent,
                counters.downlinks_sent,
                counters.downlinks_received
            ),
            (1, 1, 1)
        );
        gw.wipe();
        assert_eq!(gw.counters(), GatewayCounters::default());
        assert!(!gw.has_seen_outbound_event("c"));
    }

    #[test]
    fn directed_relay_gates_check_direction_cell_and_signature_once() {
        use bitchat_wire::NostrCarrierDirection as Dir;
        let mut gw = GatewaySessionState::new();
        let mut br = BridgeSessionState::new();
        let mut gateway = |dir, cell: &str, valid| {
            gw.verify_directed_carrier_for_relay(
                dir,
                cell,
                "e",
                NOSTR_KIND_EPHEMERAL_EVENT,
                NOW_SECS,
                "hi",
                &tag("g"),
                NOW_MS,
                || valid,
            )
        };
        let mut bridge = |dir, cell: &str, valid| {
            br.verify_directed_carrier_for_relay(
                dir,
                cell,
                "e",
                "pub",
                NOSTR_KIND_EPHEMERAL_EVENT,
                NOW_SECS,
                "hi",
                &tag("r"),
                NOW_MS,
                || valid,
            )
        };
        type Gate<'a> = &'a mut dyn FnMut(Dir, &str, bool) -> bool;
        let gates: [(Gate, Dir, Dir); 2] = [
            (&mut gateway, Dir::ToGateway, Dir::FromGateway),
            (&mut bridge, Dir::ToBridge, Dir::FromBridge),
        ];
        for (gate, right, wrong) in gates {
            assert!(!gate(wrong, CELL, true));
            assert!(!gate(right, "bad cell", true));
            assert!(!gate(right, "9Q8YYK", true), "not canonical");
            assert!(!gate(right, "9q8yym", true), "tag mismatch");
            assert!(!gate(right, CELL, false), "forged");
            assert!(gate(right, CELL, true));
            assert!(!gate(right, CELL, true), "relayed once only");
        }
    }

    #[test]
    fn bridge_uplinks_queue_offline_and_downlinks_inject_once() {
        use bitchat_wire::NostrCarrierDirection as Dir;
        let mut br = BridgeSessionState::new();
        let receive = |br: &mut BridgeSessionState, dir, id: &str, online, blocked| {
            br.admit_mesh_carrier(
                dir,
                CELL,
                id,
                "pub",
                NOSTR_KIND_EPHEMERAL_EVENT,
                NOW_SECS,
                "hi",
                &tag("r"),
                "{}",
                "peer",
                dir == Dir::ToBridge,
                online,
                blocked,
                NOW_MS,
                || true,
            )
        };
        let injected = |o: BridgeCarrierOutcome| match o {
            BridgeCarrierOutcome::DeliverDownlink {
                should_inject_message,
                ..
            } => should_inject_message,
            other => panic!("expected a downlink, got {other:?}"),
        };
        let rejected = BridgeCarrierOutcome::Rejected;
        assert_eq!(receive(&mut br, Dir::ToBridge, "u1", true, false), rejected);
        br.set_enabled(true);
        assert!(br.is_enabled());
        assert_eq!(
            receive(&mut br, Dir::ToGateway, "u1", true, false),
            rejected
        );
        for (id, online) in [("u1", true), ("u2", false)] {
            match receive(&mut br, Dir::ToBridge, id, online, false) {
                BridgeCarrierOutcome::AcceptedUplink {
                    should_publish_now,
                    queued_for_later,
                    ..
                } => assert_eq!((should_publish_now, queued_for_later), (online, !online)),
                other => panic!("expected an uplink, got {other:?}"),
            }
        }
        assert_eq!(
            receive(&mut br, Dir::ToBridge, "u2", false, false),
            rejected
        );
        assert_eq!(br.drain_queued_uplinks(NOW_MS).len(), 1);
        br.mark_uplink_sent("u2".into());
        assert!(br.has_published("u2"));
        assert!(!br.mark_injected_event("u2".into()), "own event");

        assert!(injected(receive(
            &mut br,
            Dir::FromBridge,
            "d1",
            true,
            false
        )));
        assert!(!injected(receive(
            &mut br,
            Dir::FromBridge,
            "d1",
            true,
            false
        )));
        assert!(!injected(receive(
            &mut br,
            Dir::FromBridge,
            "u2",
            true,
            false
        )));
        assert!(!injected(receive(
            &mut br,
            Dir::FromBridge,
            "d2",
            true,
            true
        )));
        br.increment_rendezvous_injected();
        assert_eq!(br.counters().uplinks_accepted, 2);
        assert_eq!(br.counters().rendezvous_injected, 1);
    }

    #[test]
    fn bridge_pending_downlinks_yield_to_radio_and_participants_expire() {
        let mut br = BridgeSessionState::new();
        br.set_enabled(true);
        let item = |id: &str, hint: Option<&str>| PendingDownlinkItem {
            scope: CELL.into(),
            event_id: id.into(),
            created_at_secs: NOW_SECS,
            event_json: "{}".into(),
            allow_published_event: false,
            live_location_token: None,
            radio_message_id_hint: hint.map(str::to_owned),
        };
        for (id, hint) in [("a", Some("m1")), ("b", Some("m2")), ("c", None)] {
            assert!(br.enqueue_downlink(item(id, hint)));
        }
        br.on_authenticated_radio_message("m1".into());
        br.remove_pending_downlinks_by_radio_hint("m2");
        assert_eq!(br.pending_downlink_count(), 1);
        assert_eq!(br.pop_next_downlink(NOW_MS).unwrap().event_id, "c");
        br.mark_downlink_emitted("c".into(), NOW_MS);
        assert!(!br.enqueue_downlink(item("c", None)));
        assert!(br.enqueue_downlink(item("d", None)));
        br.clear_pending_downlinks();
        assert!(br.drain_due_downlinks(NOW_MS).ready.is_empty());

        assert_eq!(br.next_participant_prune_delay_ms(NOW_MS), None);
        br.record_participant("AA".into(), Some("ann".into()), NOW_MS);
        br.record_participant("bb".into(), None, NOW_MS + 5_000);
        let names: Vec<String> = br
            .sorted_participants()
            .into_iter()
            .map(|p| p.pubkey)
            .collect();
        assert_eq!(names, ["bb", "AA"]);
        assert_eq!(
            br.next_participant_prune_delay_ms(NOW_MS),
            Some(BRIDGE_PARTICIPANT_FRESHNESS_MS)
        );
        assert!(!br.prune_participants(NOW_MS + BRIDGE_PARTICIPANT_FRESHNESS_MS));
        assert!(br.prune_participants(NOW_MS + BRIDGE_PARTICIPANT_FRESHNESS_MS + 1));
        assert!(!br.remove_participant(" "));
        assert!(br.remove_participant("BB"));
        assert!(br.sorted_participants().is_empty());
    }

    #[test]
    fn rendezvous_admission_never_calls_identity_lookup_on_forged_event_and_marks_own_published() {
        let mut br = BridgeSessionState::new();
        br.set_enabled(true);
        let subscribed = vec![CELL.to_owned()];
        let tags = vec![
            vec!["r".into(), CELL.into()],
            vec!["n".into(), "alice".into()],
        ];

        // Forged signature must reject BEFORE calling is_own_event or is_sender_blocked,
        // and must NOT poison dedup for the legitimate copy with the same event_id.
        let mut own_called = false;
        let mut blocked_called = false;
        let forged = br.admit_rendezvous_event(
            "ev-r1",
            "aaaa1111",
            NOSTR_KIND_EPHEMERAL_EVENT,
            NOW_SECS,
            "hello",
            &tags,
            &subscribed,
            NOW_MS,
            || false,
            |_, _| {
                own_called = true;
                false
            },
            |_| {
                blocked_called = true;
                false
            },
        );
        assert_eq!(forged, BridgeRendezvousAdmission::Rejected);
        assert!(!own_called);
        assert!(!blocked_called);

        // Verified copy succeeds and checks radio observation.
        let ok = br.admit_rendezvous_event(
            "ev-r1",
            "aaaa1111",
            NOSTR_KIND_EPHEMERAL_EVENT,
            NOW_SECS,
            "hello",
            &tags,
            &subscribed,
            NOW_MS,
            || true,
            |_, _| false,
            |_| false,
        );
        assert!(matches!(
            ok,
            BridgeRendezvousAdmission::Message {
                ref cell,
                radio_already_observed: false,
                ..
            } if cell == CELL
        ));

        // Own event marks published and does not record as participant.
        let own = br.admit_rendezvous_event(
            "ev-own",
            "self9999",
            NOSTR_KIND_GEOHASH_PRESENCE,
            NOW_SECS,
            "",
            &tags,
            &subscribed,
            NOW_MS,
            || true,
            |pk, _| pk == "self9999",
            |_| false,
        );
        assert_eq!(
            own,
            BridgeRendezvousAdmission::OwnEvent {
                cell: CELL.to_owned()
            }
        );
        assert!(br.has_published("ev-own"));
        assert!(br.sorted_participants().is_empty());

        // Remote presence records participant.
        let pres = br.admit_rendezvous_event(
            "ev-pres",
            "bbbb2222",
            NOSTR_KIND_GEOHASH_PRESENCE,
            NOW_SECS,
            "",
            &tags,
            &subscribed,
            NOW_MS,
            || true,
            |_, _| false,
            |_| false,
        );
        assert_eq!(
            pres,
            BridgeRendezvousAdmission::Presence {
                cell: CELL.to_owned(),
                pubkey: "bbbb2222".to_owned(),
            }
        );
        assert_eq!(br.sorted_participants().len(), 1);
    }
}
