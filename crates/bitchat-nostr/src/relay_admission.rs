use std::collections::{BTreeMap, HashMap, VecDeque};

use serde_json::{Map, Value};

use crate::error::NostrError;
use crate::event::{NostrEvent, MAX_INBOUND_EVENT_JSON_BYTES};
use crate::interop::{
    NostrDeduplicationStats, NostrEventDeduplicator, DEFAULT_EVENT_DEDUP_CAPACITY,
};

/// Default maximum inbound relay WebSocket text frame size (256 KiB, matches iOS `nostrMaxInboundMessageBytes`).
pub const DEFAULT_MAX_INBOUND_RELAY_MESSAGE_BYTES: usize = MAX_INBOUND_EVENT_JSON_BYTES;
/// Forged-signature strikes within rolling window before quarantining a relay (`TransportConfig`).
pub const DEFAULT_INVALID_SIG_STRIKE_THRESHOLD: usize = 8;
/// Rolling window for forged-signature strike tracking (60 seconds).
pub const DEFAULT_INVALID_SIG_STRIKE_WINDOW_MS: u64 = 60_000;
/// Escalating quarantine cooldown ladder (60s -> 120s -> 300s cap).
pub const DEFAULT_INVALID_SIG_COOLDOWN_LADDER_MS: [u64; 3] = [60_000, 120_000, 300_000];
/// Healthy connected uptime with zero active strikes required to reset escalation level (5 minutes).
pub const DEFAULT_INVALID_SIG_HEALTHY_RESET_MS: u64 = 300_000;

/// NIP-01 subscription filter with deterministic sorted JSON encoding and client-side matching.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NostrFilter {
    pub ids: Option<Vec<String>>,
    pub authors: Option<Vec<String>>,
    pub kinds: Option<Vec<u32>>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub limit: Option<u32>,
    /// Tag name (without leading `#`, e.g. `"p"`, `"g"`, `"e"`, `"r"`) -> required values.
    pub tag_filters: BTreeMap<String, Vec<String>>,
}

impl NostrFilter {
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::new();
        if let Some(ref ids) = self.ids {
            obj.insert(
                "ids".to_string(),
                Value::Array(ids.iter().cloned().map(Value::String).collect()),
            );
        }
        if let Some(ref authors) = self.authors {
            obj.insert(
                "authors".to_string(),
                Value::Array(authors.iter().cloned().map(Value::String).collect()),
            );
        }
        if let Some(ref kinds) = self.kinds {
            obj.insert(
                "kinds".to_string(),
                Value::Array(kinds.iter().map(|&k| Value::from(k)).collect()),
            );
        }
        if let Some(since) = self.since {
            obj.insert("since".to_string(), Value::from(since));
        }
        if let Some(until) = self.until {
            obj.insert("until".to_string(), Value::from(until));
        }
        if let Some(limit) = self.limit {
            obj.insert("limit".to_string(), Value::from(limit));
        }
        for (tag, values) in &self.tag_filters {
            let key = if tag.starts_with('#') {
                tag.clone()
            } else {
                format!("#{tag}")
            };
            obj.insert(
                key,
                Value::Array(values.iter().cloned().map(Value::String).collect()),
            );
        }
        Value::Object(obj)
    }

    pub fn to_json(&self) -> Result<String, NostrError> {
        serde_json::to_string(&self.to_json_value())
            .map_err(|e| NostrError::InvalidJson(e.to_string()))
    }

    /// Evaluate whether `event` matches this NIP-01 filter.
    ///
    /// Preserves Android/iOS BitChat semantics:
    /// - `ids`, `authors`, `kinds`: exact match if filter field is `Some`.
    /// - `since` / `until`: inclusive timestamp bounds (`created_at >= since`, `created_at <= until`).
    /// - Tag filters: `#g`/`#G` matches case-insensitively on both tag name and value; all other
    ///   tag filters (`#p`, `#e`, `#d`, `#r`, `#x`, etc.) match case-sensitively.
    pub fn matches(&self, event: &NostrEvent) -> bool {
        if let Some(ref ids) = self.ids {
            if !ids.iter().any(|id| id == &event.id) {
                return false;
            }
        }
        if let Some(ref authors) = self.authors {
            if !authors.iter().any(|a| a == &event.pubkey) {
                return false;
            }
        }
        if let Some(ref kinds) = self.kinds {
            if !kinds.contains(&event.kind) {
                return false;
            }
        }
        if let Some(since) = self.since {
            if event.created_at < since {
                return false;
            }
        }
        if let Some(until) = self.until {
            if event.created_at > until {
                return false;
            }
        }
        for (raw_tag, required_values) in &self.tag_filters {
            let tag_name = raw_tag.strip_prefix('#').unwrap_or(raw_tag.as_str());
            let is_geohash_tag = tag_name.eq_ignore_ascii_case("g");
            let matched = event.tags.iter().any(|tag| {
                if tag.len() < 2 {
                    return false;
                }
                let name_ok = if is_geohash_tag {
                    tag[0].eq_ignore_ascii_case(tag_name)
                } else {
                    tag[0] == tag_name
                };
                if !name_ok {
                    return false;
                }
                required_values.iter().any(|req| {
                    if is_geohash_tag {
                        tag[1].eq_ignore_ascii_case(req)
                    } else {
                        tag[1] == *req
                    }
                })
            });
            if !matched {
                return false;
            }
        }
        true
    }
}

/// Encode NIP-01 client-to-relay `["EVENT", <event>]` message.
pub fn encode_client_event(event: &NostrEvent) -> Result<String, NostrError> {
    let event_val =
        serde_json::to_value(event).map_err(|e| NostrError::InvalidJson(e.to_string()))?;
    let frame = Value::Array(vec![Value::String("EVENT".to_string()), event_val]);
    serde_json::to_string(&frame).map_err(|e| NostrError::InvalidJson(e.to_string()))
}

/// Encode NIP-01 client-to-relay `["REQ", <subscription_id>, <filter1>, ...]` message.
pub fn encode_client_req(
    subscription_id: &str,
    filters: &[NostrFilter],
) -> Result<String, NostrError> {
    let mut arr = Vec::with_capacity(2 + filters.len());
    arr.push(Value::String("REQ".to_string()));
    arr.push(Value::String(subscription_id.to_string()));
    for f in filters {
        arr.push(f.to_json_value());
    }
    serde_json::to_string(&Value::Array(arr)).map_err(|e| NostrError::InvalidJson(e.to_string()))
}

/// Encode NIP-01 client-to-relay `["CLOSE", <subscription_id>]` message.
pub fn encode_client_close(subscription_id: &str) -> Result<String, NostrError> {
    let frame = Value::Array(vec![
        Value::String("CLOSE".to_string()),
        Value::String(subscription_id.to_string()),
    ]);
    serde_json::to_string(&frame).map_err(|e| NostrError::InvalidJson(e.to_string()))
}

/// Parsed NIP-01 relay-to-client frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayInboundMessage {
    Event {
        subscription_id: String,
        event: NostrEvent,
    },
    Eose {
        subscription_id: String,
    },
    Ok {
        event_id: String,
        accepted: bool,
        message: String,
    },
    Notice {
        message: String,
    },
    Closed {
        subscription_id: String,
        message: String,
    },
    Auth {
        challenge: String,
    },
    Unknown {
        message_type: String,
    },
}

/// Parse a raw NIP-01 relay-to-client JSON frame enforcing byte ceiling and strict `NostrEvent`
/// field/tag bounds (`MAX_EVENT_TAGS`, `MAX_EVENT_TAG_VALUES`, `MAX_EVENT_TAG_VALUE_BYTES`).
pub fn parse_relay_message(
    raw_json: &str,
    max_bytes: usize,
) -> Result<RelayInboundMessage, NostrError> {
    if raw_json.len() > max_bytes {
        return Err(NostrError::InvalidEvent(
            "inbound relay frame exceeds byte limit",
        ));
    }
    let parsed: Value =
        serde_json::from_str(raw_json).map_err(|e| NostrError::InvalidJson(e.to_string()))?;
    let Some(arr) = parsed.as_array() else {
        return Err(NostrError::InvalidEvent(
            "inbound relay frame must be a JSON array",
        ));
    };
    let Some(msg_type) = arr.first().and_then(Value::as_str) else {
        return Err(NostrError::InvalidEvent(
            "inbound relay frame missing message type",
        ));
    };

    match msg_type {
        "EVENT" => {
            if arr.len() < 3 {
                return Ok(RelayInboundMessage::Unknown {
                    message_type: msg_type.to_string(),
                });
            }
            let Some(sub_id) = arr[1].as_str() else {
                return Ok(RelayInboundMessage::Unknown {
                    message_type: msg_type.to_string(),
                });
            };
            let event = parse_strict_event_value(&arr[2])?;
            Ok(RelayInboundMessage::Event {
                subscription_id: sub_id.to_string(),
                event,
            })
        }
        "EOSE" => {
            let Some(sub_id) = arr.get(1).and_then(Value::as_str) else {
                return Ok(RelayInboundMessage::Unknown {
                    message_type: msg_type.to_string(),
                });
            };
            Ok(RelayInboundMessage::Eose {
                subscription_id: sub_id.to_string(),
            })
        }
        "OK" => {
            if arr.len() < 3 {
                return Ok(RelayInboundMessage::Unknown {
                    message_type: msg_type.to_string(),
                });
            }
            let (Some(event_id), Some(accepted)) = (arr[1].as_str(), arr[2].as_bool()) else {
                return Ok(RelayInboundMessage::Unknown {
                    message_type: msg_type.to_string(),
                });
            };
            let message = arr.get(3).and_then(Value::as_str).unwrap_or("").to_string();
            Ok(RelayInboundMessage::Ok {
                event_id: event_id.to_string(),
                accepted,
                message,
            })
        }
        "NOTICE" => {
            let Some(message) = arr.get(1).and_then(Value::as_str) else {
                return Ok(RelayInboundMessage::Unknown {
                    message_type: msg_type.to_string(),
                });
            };
            Ok(RelayInboundMessage::Notice {
                message: message.to_string(),
            })
        }
        "CLOSED" => {
            // Strict NIP-01: requires both subscription_id and reason string (matches Android `NostrResponseTest`).
            let (Some(sub_id), Some(message)) = (
                arr.get(1).and_then(Value::as_str),
                arr.get(2).and_then(Value::as_str),
            ) else {
                return Ok(RelayInboundMessage::Unknown {
                    message_type: msg_type.to_string(),
                });
            };
            Ok(RelayInboundMessage::Closed {
                subscription_id: sub_id.to_string(),
                message: message.to_string(),
            })
        }
        "AUTH" => {
            let Some(challenge) = arr.get(1).and_then(Value::as_str) else {
                return Ok(RelayInboundMessage::Unknown {
                    message_type: msg_type.to_string(),
                });
            };
            Ok(RelayInboundMessage::Auth {
                challenge: challenge.to_string(),
            })
        }
        other => Ok(RelayInboundMessage::Unknown {
            message_type: other.to_string(),
        }),
    }
}

/// True when a NIP-01 `CLOSED` reason indicates an auth/restriction rejection where the client
/// should retain its logical subscription metadata (matches Android `NostrRelayManager`).
pub fn closed_should_keep_subscription(message: &str) -> bool {
    let trimmed = message.trim().to_ascii_lowercase();
    trimmed.starts_with("auth-required:") || trimmed.starts_with("restricted:")
}

fn parse_strict_event_value(val: &Value) -> Result<NostrEvent, NostrError> {
    let Some(obj) = val.as_object() else {
        return Err(NostrError::InvalidEvent("EVENT payload must be an object"));
    };
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .ok_or(NostrError::InvalidEvent("missing string id"))?
        .to_string();
    let pubkey = obj
        .get("pubkey")
        .and_then(Value::as_str)
        .ok_or(NostrError::InvalidEvent("missing string pubkey"))?
        .to_string();
    let created_at = obj
        .get("created_at")
        .and_then(Value::as_i64)
        .ok_or(NostrError::InvalidEvent("missing integer created_at"))?;
    let kind_i64 = obj
        .get("kind")
        .and_then(Value::as_i64)
        .ok_or(NostrError::InvalidEvent("missing integer kind"))?;
    let kind: u32 = kind_i64
        .try_into()
        .map_err(|_| NostrError::InvalidEvent("kind out of u32 range"))?;
    let content = obj
        .get("content")
        .and_then(Value::as_str)
        .ok_or(NostrError::InvalidEvent("missing string content"))?
        .to_string();
    let sig = match obj.get("sig") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(NostrError::InvalidEvent("invalid sig type")),
    };
    let tags_arr = obj
        .get("tags")
        .and_then(Value::as_array)
        .ok_or(NostrError::InvalidEvent("missing array tags"))?;
    let mut tags = Vec::with_capacity(tags_arr.len());
    for tag_val in tags_arr {
        let Some(tag_items) = tag_val.as_array() else {
            return Err(NostrError::InvalidEvent("tag entry must be an array"));
        };
        let mut tag = Vec::with_capacity(tag_items.len());
        for item in tag_items {
            let Some(s) = item.as_str() else {
                return Err(NostrError::InvalidEvent("tag item must be a string"));
            };
            tag.push(s.to_string());
        }
        tags.push(tag);
    }
    if !NostrEvent::is_within_inbound_tag_limits(&tags) {
        return Err(NostrError::InvalidEvent(
            "event tags exceed inbound safety limits",
        ));
    }
    Ok(NostrEvent {
        id,
        pubkey,
        created_at,
        kind,
        tags,
        content,
        sig,
    })
}

// ---------------------------------------------------------------------------
// Per-Relay Forged-Signature Strike Counter & Quarantine Cooldown FSM
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayQuarantineConfig {
    pub strike_threshold: usize,
    pub strike_window_ms: u64,
    pub cooldown_ladder_ms: Vec<u64>,
    pub healthy_reset_ms: u64,
}

impl Default for RelayQuarantineConfig {
    fn default() -> Self {
        Self {
            strike_threshold: DEFAULT_INVALID_SIG_STRIKE_THRESHOLD,
            strike_window_ms: DEFAULT_INVALID_SIG_STRIKE_WINDOW_MS,
            cooldown_ladder_ms: DEFAULT_INVALID_SIG_COOLDOWN_LADDER_MS.to_vec(),
            healthy_reset_ms: DEFAULT_INVALID_SIG_HEALTHY_RESET_MS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayStrikeOutcome {
    Recorded {
        strike_count: usize,
        threshold: usize,
    },
    Quarantined {
        cooldown_ms: u64,
        cooldown_until_ms: u64,
        escalation_count: u32,
    },
}

#[derive(Debug, Clone, Default)]
struct RelayStrikeState {
    strikes: VecDeque<u64>,
    connected_at_ms: Option<u64>,
    escalation_count: u32,
    cooldown_until_ms: Option<u64>,
}

/// Per-relay rolling forged-signature strike counter & escalating quarantine state machine,
/// matching iOS `NostrRelayManager+ConnectionLifecycle.swift` (L1184-1358).
#[derive(Debug, Clone)]
pub struct RelayQuarantineTracker {
    config: RelayQuarantineConfig,
    states: HashMap<String, RelayStrikeState>,
}

impl Default for RelayQuarantineTracker {
    fn default() -> Self {
        Self::new(RelayQuarantineConfig::default())
    }
}

impl RelayQuarantineTracker {
    pub fn new(mut config: RelayQuarantineConfig) -> Self {
        config.strike_threshold = config.strike_threshold.max(1);
        config.strike_window_ms = config.strike_window_ms.max(1);
        if config.cooldown_ladder_ms.is_empty() {
            config.cooldown_ladder_ms = DEFAULT_INVALID_SIG_COOLDOWN_LADDER_MS.to_vec();
        }
        Self {
            config,
            states: HashMap::new(),
        }
    }

    fn max_cooldown_ms(&self) -> u64 {
        self.config
            .cooldown_ladder_ms
            .iter()
            .copied()
            .max()
            .unwrap_or(300_000)
    }

    fn prune_and_normalize(&mut self, relay_key: &str, now_ms: u64) {
        let max_cd = self.max_cooldown_ms();
        let window = self.config.strike_window_ms;
        let healthy_reset = self.config.healthy_reset_ms;
        let mut remove_entry = false;

        if let Some(st) = self.states.get_mut(relay_key) {
            // Prune strikes older than window or ahead of clock (clock-skew hardening).
            st.strikes
                .retain(|&ts| ts <= now_ms && now_ms.saturating_sub(ts) < window);

            // Clamp abnormal future cooldown_until (clock rolled back) and clear expired cooldown.
            if let Some(until) = st.cooldown_until_ms {
                if now_ms >= until {
                    st.cooldown_until_ms = None;
                } else if until.saturating_sub(now_ms) > max_cd {
                    st.cooldown_until_ms = Some(now_ms.saturating_add(max_cd));
                }
            }

            // Reset escalation after healthy_reset_ms of clean uptime with zero active strikes.
            if let Some(conn_at) = st.connected_at_ms {
                if now_ms < conn_at {
                    st.connected_at_ms = Some(now_ms);
                } else if st.strikes.is_empty()
                    && st.cooldown_until_ms.is_none()
                    && now_ms.saturating_sub(conn_at) >= healthy_reset
                {
                    st.escalation_count = 0;
                }
            }

            if st.strikes.is_empty()
                && st.escalation_count == 0
                && st.cooldown_until_ms.is_none()
                && st.connected_at_ms.is_none()
            {
                remove_entry = true;
            }
        }
        if remove_entry {
            self.states.remove(relay_key);
        }
    }

    pub fn on_connected(&mut self, relay_key: &str, now_ms: u64) {
        self.prune_and_normalize(relay_key, now_ms);
        let st = self.states.entry(relay_key.to_string()).or_default();
        st.connected_at_ms = Some(now_ms);
    }

    pub fn on_verified_activity(&mut self, relay_key: &str, now_ms: u64) {
        self.prune_and_normalize(relay_key, now_ms);
    }

    pub fn on_disconnected(&mut self, relay_key: &str, now_ms: u64) {
        self.prune_and_normalize(relay_key, now_ms);
        let mut remove_entry = false;
        if let Some(st) = self.states.get_mut(relay_key) {
            st.connected_at_ms = None;
            if st.strikes.is_empty() && st.escalation_count == 0 && st.cooldown_until_ms.is_none() {
                remove_entry = true;
            }
        }
        if remove_entry {
            self.states.remove(relay_key);
        }
    }

    pub fn record_invalid_signature_strike(
        &mut self,
        relay_key: &str,
        now_ms: u64,
    ) -> RelayStrikeOutcome {
        self.prune_and_normalize(relay_key, now_ms);
        let threshold = self.config.strike_threshold;
        let ladder = self.config.cooldown_ladder_ms.clone();

        let st = self.states.entry(relay_key.to_string()).or_default();
        st.strikes.push_back(now_ms);

        if st.strikes.len() >= threshold {
            st.strikes.clear();
            st.connected_at_ms = None;
            st.escalation_count = st.escalation_count.saturating_add(1);
            let idx = (st.escalation_count as usize)
                .saturating_sub(1)
                .min(ladder.len() - 1);
            let cooldown_ms = ladder[idx];
            let cooldown_until_ms = now_ms.saturating_add(cooldown_ms);
            st.cooldown_until_ms = Some(cooldown_until_ms);
            RelayStrikeOutcome::Quarantined {
                cooldown_ms,
                cooldown_until_ms,
                escalation_count: st.escalation_count,
            }
        } else {
            RelayStrikeOutcome::Recorded {
                strike_count: st.strikes.len(),
                threshold,
            }
        }
    }

    pub fn remaining_cooldown_ms(&mut self, relay_key: &str, now_ms: u64) -> u64 {
        self.prune_and_normalize(relay_key, now_ms);
        self.states
            .get(relay_key)
            .and_then(|st| st.cooldown_until_ms)
            .map_or(0, |until| until.saturating_sub(now_ms))
    }

    pub fn is_quarantined(&mut self, relay_key: &str, now_ms: u64) -> bool {
        self.remaining_cooldown_ms(relay_key, now_ms) > 0
    }

    pub fn clear_relay(&mut self, relay_key: &str) {
        self.states.remove(relay_key);
    }

    pub fn clear_all(&mut self) {
        self.states.clear();
    }
}

// ---------------------------------------------------------------------------
// Unified Verify-Before-Dedup Inbound Admission Gate
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayEventAdmission {
    Admit,
    Duplicate,
    RejectScopeMismatch,
    RejectFilterMismatch,
    InvalidSignature {
        strike_count: usize,
        quarantined: bool,
        cooldown_ms: u64,
        cooldown_until_ms: u64,
    },
}

/// Unified Nostr relay inbound event gate that enforces:
/// 1. Optional relay scope check (`relay_key` in subscription's `allowed_relays`),
/// 2. Fail-closed NIP-01 `NostrFilter::matches(event)`,
/// 3. Read-only dedup check BEFORE Schnorr (never marks on miss),
/// 4. BIP-340 Schnorr signature verification BEFORE inserting into dedup cache
///    (eliminates forged-event dedup-cache poisoning attacks), and
/// 5. Per-relay forged-signature strike tracking and escalating quarantine.
#[derive(Debug, Clone)]
pub struct RelayInboundAdmissionGate {
    dedup: NostrEventDeduplicator,
    quarantine: RelayQuarantineTracker,
}

impl Default for RelayInboundAdmissionGate {
    fn default() -> Self {
        Self::new(
            DEFAULT_EVENT_DEDUP_CAPACITY,
            RelayQuarantineConfig::default(),
        )
    }
}

impl RelayInboundAdmissionGate {
    pub fn new(dedup_capacity: usize, quarantine_config: RelayQuarantineConfig) -> Self {
        Self {
            dedup: NostrEventDeduplicator::new(dedup_capacity),
            quarantine: RelayQuarantineTracker::new(quarantine_config),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn admit_event(
        &mut self,
        relay_key: &str,
        event: &NostrEvent,
        filter: Option<&NostrFilter>,
        allowed_relays: Option<&[String]>,
        observe_only: bool,
        now_ms: u64,
    ) -> RelayEventAdmission {
        if let Some(allowed) = allowed_relays {
            if !allowed.iter().any(|r| r == relay_key) {
                return RelayEventAdmission::RejectScopeMismatch;
            }
        }
        if let Some(f) = filter {
            if !f.matches(event) {
                return RelayEventAdmission::RejectFilterMismatch;
            }
        }
        if !observe_only && self.dedup.contains(&event.id) {
            return RelayEventAdmission::Duplicate;
        }
        if !event.verify_signature() {
            return match self
                .quarantine
                .record_invalid_signature_strike(relay_key, now_ms)
            {
                RelayStrikeOutcome::Recorded { strike_count, .. } => {
                    RelayEventAdmission::InvalidSignature {
                        strike_count,
                        quarantined: false,
                        cooldown_ms: 0,
                        cooldown_until_ms: 0,
                    }
                }
                RelayStrikeOutcome::Quarantined {
                    cooldown_ms,
                    cooldown_until_ms,
                    ..
                } => RelayEventAdmission::InvalidSignature {
                    strike_count: self.quarantine.config.strike_threshold,
                    quarantined: true,
                    cooldown_ms,
                    cooldown_until_ms,
                },
            };
        }

        self.quarantine.on_verified_activity(relay_key, now_ms);
        if !observe_only && self.dedup.is_duplicate(&event.id) {
            return RelayEventAdmission::Duplicate;
        }
        RelayEventAdmission::Admit
    }

    pub fn on_connected(&mut self, relay_key: &str, now_ms: u64) {
        self.quarantine.on_connected(relay_key, now_ms);
    }

    pub fn on_disconnected(&mut self, relay_key: &str, now_ms: u64) {
        self.quarantine.on_disconnected(relay_key, now_ms);
    }

    pub fn is_quarantined(&mut self, relay_key: &str, now_ms: u64) -> bool {
        self.quarantine.is_quarantined(relay_key, now_ms)
    }

    pub fn remaining_cooldown_ms(&mut self, relay_key: &str, now_ms: u64) -> u64 {
        self.quarantine.remaining_cooldown_ms(relay_key, now_ms)
    }

    pub fn clear_relay_quarantine(&mut self, relay_key: &str) {
        self.quarantine.clear_relay(relay_key);
    }

    pub fn clear_all_quarantines(&mut self) {
        self.quarantine.clear_all();
    }

    pub fn dedup_contains(&self, event_id: &str) -> bool {
        self.dedup.contains(event_id)
    }

    pub fn dedup_len(&self) -> usize {
        self.dedup.len()
    }

    pub fn dedup_stats(&self) -> NostrDeduplicationStats {
        self.dedup.stats()
    }

    pub fn clear_dedup(&mut self) {
        self.dedup.clear();
    }

    pub fn clear_all(&mut self) {
        self.dedup.clear();
        self.quarantine.clear_all();
    }
}
