use std::collections::BTreeMap;
use std::sync::Mutex;

use bitchat_nostr as nostr;

use crate::nostr::{GeoRelayEntry, NostrDeduplicationStats, NostrError, NostrEvent};

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NostrFilterTagEntry {
    pub tag: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NostrFilterRecord {
    pub ids: Option<Vec<String>>,
    pub authors: Option<Vec<String>>,
    pub kinds: Option<Vec<u32>>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub limit: Option<u32>,
    pub tag_filters: Vec<NostrFilterTagEntry>,
}

impl From<NostrFilterRecord> for nostr::NostrFilter {
    fn from(r: NostrFilterRecord) -> Self {
        let mut map = BTreeMap::new();
        for entry in r.tag_filters {
            map.insert(entry.tag, entry.values);
        }
        Self {
            ids: r.ids,
            authors: r.authors,
            kinds: r.kinds,
            since: r.since,
            until: r.until,
            limit: r.limit,
            tag_filters: map,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum RelayInboundMessageFfi {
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

impl From<nostr::RelayInboundMessage> for RelayInboundMessageFfi {
    fn from(m: nostr::RelayInboundMessage) -> Self {
        match m {
            nostr::RelayInboundMessage::Event {
                subscription_id,
                event,
            } => Self::Event {
                subscription_id,
                event: event.into(),
            },
            nostr::RelayInboundMessage::Eose { subscription_id } => Self::Eose { subscription_id },
            nostr::RelayInboundMessage::Ok {
                event_id,
                accepted,
                message,
            } => Self::Ok {
                event_id,
                accepted,
                message,
            },
            nostr::RelayInboundMessage::Notice { message } => Self::Notice { message },
            nostr::RelayInboundMessage::Closed {
                subscription_id,
                message,
            } => Self::Closed {
                subscription_id,
                message,
            },
            nostr::RelayInboundMessage::Auth { challenge } => Self::Auth { challenge },
            nostr::RelayInboundMessage::Unknown { message_type } => Self::Unknown { message_type },
        }
    }
}

#[uniffi::export]
pub fn nostr_filter_to_json(filter: NostrFilterRecord) -> Result<String, NostrError> {
    let core: nostr::NostrFilter = filter.into();
    core.to_json().map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_filter_matches(filter: NostrFilterRecord, event: NostrEvent) -> bool {
    let core_filter: nostr::NostrFilter = filter.into();
    let core_event: nostr::NostrEvent = event.into();
    core_filter.matches(&core_event)
}

#[uniffi::export]
pub fn nostr_encode_client_event(event: NostrEvent) -> Result<String, NostrError> {
    let core_event: nostr::NostrEvent = event.into();
    nostr::encode_client_event(&core_event).map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_encode_client_req(
    subscription_id: String,
    filters: Vec<NostrFilterRecord>,
) -> Result<String, NostrError> {
    let core_filters: Vec<nostr::NostrFilter> = filters.into_iter().map(Into::into).collect();
    nostr::encode_client_req(&subscription_id, &core_filters).map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_encode_client_close(subscription_id: String) -> Result<String, NostrError> {
    nostr::encode_client_close(&subscription_id).map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_parse_relay_message(
    raw_json: String,
    max_bytes: u32,
) -> Result<RelayInboundMessageFfi, NostrError> {
    let limit = if max_bytes == 0 {
        nostr::DEFAULT_MAX_INBOUND_RELAY_MESSAGE_BYTES
    } else {
        max_bytes as usize
    };
    nostr::parse_relay_message(&raw_json, limit)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_closed_should_keep_subscription(message: String) -> bool {
    nostr::closed_should_keep_subscription(&message)
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RelayQuarantineConfigRecord {
    pub strike_threshold: u32,
    pub strike_window_ms: u64,
    pub cooldown_ladder_ms: Vec<u64>,
    pub healthy_reset_ms: u64,
}

impl From<RelayQuarantineConfigRecord> for nostr::RelayQuarantineConfig {
    fn from(c: RelayQuarantineConfigRecord) -> Self {
        Self {
            strike_threshold: c.strike_threshold as usize,
            strike_window_ms: c.strike_window_ms,
            cooldown_ladder_ms: c.cooldown_ladder_ms,
            healthy_reset_ms: c.healthy_reset_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum RelayEventAdmissionFfi {
    Admit,
    Duplicate,
    RejectScopeMismatch,
    RejectFilterMismatch,
    InvalidSignature {
        strike_count: u32,
        quarantined: bool,
        cooldown_ms: u64,
        cooldown_until_ms: u64,
    },
}

impl From<nostr::RelayEventAdmission> for RelayEventAdmissionFfi {
    fn from(a: nostr::RelayEventAdmission) -> Self {
        match a {
            nostr::RelayEventAdmission::Admit => Self::Admit,
            nostr::RelayEventAdmission::Duplicate => Self::Duplicate,
            nostr::RelayEventAdmission::RejectScopeMismatch => Self::RejectScopeMismatch,
            nostr::RelayEventAdmission::RejectFilterMismatch => Self::RejectFilterMismatch,
            nostr::RelayEventAdmission::InvalidSignature {
                strike_count,
                quarantined,
                cooldown_ms,
                cooldown_until_ms,
            } => Self::InvalidSignature {
                strike_count: strike_count as u32,
                quarantined,
                cooldown_ms,
                cooldown_until_ms,
            },
        }
    }
}

#[derive(Default, uniffi::Object)]
pub struct RelayInboundAdmissionGate {
    inner: Mutex<nostr::RelayInboundAdmissionGate>,
}

#[uniffi::export]
impl RelayInboundAdmissionGate {
    #[uniffi::constructor]
    pub fn with_defaults() -> Self {
        Self::default()
    }

    #[uniffi::constructor]
    pub fn new(dedup_capacity: u32, config: RelayQuarantineConfigRecord) -> Self {
        Self {
            inner: Mutex::new(nostr::RelayInboundAdmissionGate::new(
                dedup_capacity as usize,
                config.into(),
            )),
        }
    }

    pub fn admit_event(
        &self,
        relay_key: String,
        event: NostrEvent,
        filter: Option<NostrFilterRecord>,
        allowed_relays: Option<Vec<String>>,
        observe_only: bool,
        now_ms: u64,
    ) -> RelayEventAdmissionFfi {
        let core_event: nostr::NostrEvent = event.into();
        let core_filter: Option<nostr::NostrFilter> = filter.map(Into::into);
        self.inner
            .lock()
            .unwrap()
            .admit_event(
                &relay_key,
                &core_event,
                core_filter.as_ref(),
                allowed_relays.as_deref(),
                observe_only,
                now_ms,
            )
            .into()
    }

    pub fn on_connected(&self, relay_key: String, now_ms: u64) {
        self.inner.lock().unwrap().on_connected(&relay_key, now_ms);
    }

    pub fn on_disconnected(&self, relay_key: String, now_ms: u64) {
        self.inner
            .lock()
            .unwrap()
            .on_disconnected(&relay_key, now_ms);
    }

    pub fn is_quarantined(&self, relay_key: String, now_ms: u64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .is_quarantined(&relay_key, now_ms)
    }

    pub fn remaining_cooldown_ms(&self, relay_key: String, now_ms: u64) -> u64 {
        self.inner
            .lock()
            .unwrap()
            .remaining_cooldown_ms(&relay_key, now_ms)
    }

    pub fn clear_relay_quarantine(&self, relay_key: String) {
        self.inner
            .lock()
            .unwrap()
            .clear_relay_quarantine(&relay_key);
    }

    pub fn clear_all_quarantines(&self) {
        self.inner.lock().unwrap().clear_all_quarantines();
    }

    /// Forgets an admitted event, so a relay may deliver it again. Call it when
    /// `nostr_dm_preflight_and_decrypt` drops a message for its timestamp.
    pub fn forget_event(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().forget_event(&event_id)
    }

    pub fn dedup_contains(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().dedup_contains(&event_id)
    }

    pub fn dedup_len(&self) -> u64 {
        self.inner.lock().unwrap().dedup_len() as u64
    }

    pub fn dedup_stats(&self) -> NostrDeduplicationStats {
        self.inner.lock().unwrap().dedup_stats().into()
    }

    pub fn clear_dedup(&self) {
        self.inner.lock().unwrap().clear_dedup();
    }

    pub fn clear_all(&self) {
        self.inner.lock().unwrap().clear_all();
    }
}

// --- Strict Anti-Eclipse Geo-Relay Directory CSV Validation ---

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct RelayDirectoryValidationPolicyRecord {
    pub max_bytes: u32,
    pub max_rows: u32,
    pub max_entries: u32,
    pub min_entries: u32,
    pub min_retained_fraction: f64,
    pub allow_onion: bool,
}

impl From<RelayDirectoryValidationPolicyRecord> for nostr::RelayDirectoryValidationPolicy {
    fn from(p: RelayDirectoryValidationPolicyRecord) -> Self {
        Self {
            max_bytes: p.max_bytes as usize,
            max_rows: p.max_rows as usize,
            max_entries: p.max_entries as usize,
            min_entries: p.min_entries as usize,
            min_retained_fraction: p.min_retained_fraction,
            allow_onion: p.allow_onion,
        }
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum RelayDirectoryErrorFfi {
    #[error("relay directory CSV is empty")]
    Empty,
    #[error("relay directory CSV exceeds maximum byte limit")]
    ExceedsMaxBytes,
    #[error("relay directory CSV is not valid UTF-8")]
    InvalidUtf8,
    #[error("relay directory CSV must not begin with a UTF-8 BOM")]
    ContainsUtf8Bom,
    #[error("relay directory CSV exceeds maximum row count")]
    TooManyRows,
    #[error("relay directory CSV header is invalid")]
    InvalidHeader,
    #[error("relay directory CSV row is malformed")]
    MalformedRow,
    #[error("relay directory CSV contains an invalid or disallowed relay address")]
    InvalidRelayAddress,
    #[error("relay directory CSV contains invalid or out-of-range coordinates")]
    InvalidCoordinates,
    #[error("relay directory CSV contains conflicting coordinates for the same relay host")]
    ConflictingCoordinates,
    #[error("relay directory CSV exceeds maximum unique entry count")]
    TooManyEntries,
    #[error("relay directory CSV has fewer entries than required minimum")]
    TooFewEntries,
    #[error("relay directory retention fraction must be finite and within [0.0, 1.0]")]
    InvalidRetentionPolicy,
    #[error("relay directory CSV fails anti-eclipse baseline retention threshold")]
    RetentionBelowThreshold,
}

impl From<nostr::RelayDirectoryError> for RelayDirectoryErrorFfi {
    fn from(e: nostr::RelayDirectoryError) -> Self {
        match e {
            nostr::RelayDirectoryError::Empty => Self::Empty,
            nostr::RelayDirectoryError::ExceedsMaxBytes => Self::ExceedsMaxBytes,
            nostr::RelayDirectoryError::InvalidUtf8 => Self::InvalidUtf8,
            nostr::RelayDirectoryError::ContainsUtf8Bom => Self::ContainsUtf8Bom,
            nostr::RelayDirectoryError::TooManyRows => Self::TooManyRows,
            nostr::RelayDirectoryError::InvalidHeader => Self::InvalidHeader,
            nostr::RelayDirectoryError::MalformedRow => Self::MalformedRow,
            nostr::RelayDirectoryError::InvalidRelayAddress => Self::InvalidRelayAddress,
            nostr::RelayDirectoryError::InvalidCoordinates => Self::InvalidCoordinates,
            nostr::RelayDirectoryError::ConflictingCoordinates => Self::ConflictingCoordinates,
            nostr::RelayDirectoryError::TooManyEntries => Self::TooManyEntries,
            nostr::RelayDirectoryError::TooFewEntries => Self::TooFewEntries,
            nostr::RelayDirectoryError::InvalidRetentionPolicy => Self::InvalidRetentionPolicy,
            nostr::RelayDirectoryError::RetentionBelowThreshold => Self::RetentionBelowThreshold,
        }
    }
}

#[uniffi::export]
pub fn nostr_relay_directory_live_policy() -> RelayDirectoryValidationPolicyRecord {
    let p = nostr::RelayDirectoryValidationPolicy::live_remote();
    RelayDirectoryValidationPolicyRecord {
        max_bytes: p.max_bytes as u32,
        max_rows: p.max_rows as u32,
        max_entries: p.max_entries as u32,
        min_entries: p.min_entries as u32,
        min_retained_fraction: p.min_retained_fraction,
        allow_onion: p.allow_onion,
    }
}

#[uniffi::export]
pub fn nostr_relay_directory_local_policy() -> RelayDirectoryValidationPolicyRecord {
    let p = nostr::RelayDirectoryValidationPolicy::local_cache();
    RelayDirectoryValidationPolicyRecord {
        max_bytes: p.max_bytes as u32,
        max_rows: p.max_rows as u32,
        max_entries: p.max_entries as u32,
        min_entries: p.min_entries as u32,
        min_retained_fraction: p.min_retained_fraction,
        allow_onion: p.allow_onion,
    }
}

#[uniffi::export]
pub fn nostr_validate_directory_relay_address(raw: String, allow_onion: bool) -> Option<String> {
    nostr::validate_directory_relay_address(&raw, allow_onion)
}

#[uniffi::export]
pub fn nostr_validate_relay_directory_csv(
    csv_bytes: Vec<u8>,
    policy: RelayDirectoryValidationPolicyRecord,
    baseline: Option<Vec<GeoRelayEntry>>,
) -> Result<Vec<GeoRelayEntry>, RelayDirectoryErrorFfi> {
    let core_policy: nostr::RelayDirectoryValidationPolicy = policy.into();
    let core_baseline: Option<Vec<nostr::GeoRelayEntry>> = baseline.map(|entries| {
        entries
            .into_iter()
            .map(|e| nostr::GeoRelayEntry {
                url: e.url,
                latitude: e.latitude,
                longitude: e.longitude,
            })
            .collect()
    });
    let validated =
        nostr::validate_relay_directory_csv(&csv_bytes, &core_policy, core_baseline.as_deref())?;
    Ok(validated
        .into_iter()
        .map(|e| GeoRelayEntry {
            url: e.url,
            latitude: e.latitude,
            longitude: e.longitude,
        })
        .collect())
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct HeldRelayDirectoryRecord {
    pub relays: Vec<GeoRelayEntry>,
    pub since_ms: i64,
}

#[derive(Debug, Clone, PartialEq, uniffi::Enum)]
pub enum RemoteRelayDirectoryDecisionFfi {
    Reject,
    Accept {
        relays: Vec<GeoRelayEntry>,
    },
    Hold {
        relays: Vec<GeoRelayEntry>,
        since_ms: i64,
    },
}

fn to_core_geo_relays(entries: Vec<GeoRelayEntry>) -> Vec<nostr::GeoRelayEntry> {
    entries
        .into_iter()
        .map(|e| nostr::GeoRelayEntry {
            url: e.url,
            latitude: e.latitude,
            longitude: e.longitude,
        })
        .collect()
}

fn from_core_geo_relays(entries: Vec<nostr::GeoRelayEntry>) -> Vec<GeoRelayEntry> {
    entries
        .into_iter()
        .map(|e| GeoRelayEntry {
            url: e.url,
            latitude: e.latitude,
            longitude: e.longitude,
        })
        .collect()
}

#[uniffi::export]
pub fn nostr_relay_directory_hold_period_ms() -> i64 {
    nostr::RELAY_DIRECTORY_HOLD_PERIOD_MS
}

#[uniffi::export]
pub fn nostr_relay_directory_meets_retention_threshold(
    candidate: Vec<GeoRelayEntry>,
    baseline: Vec<GeoRelayEntry>,
    min_retained_fraction: f64,
) -> bool {
    let c = to_core_geo_relays(candidate);
    let b = to_core_geo_relays(baseline);
    nostr::meets_retention_threshold(&c, &b, min_retained_fraction)
}

#[uniffi::export]
pub fn nostr_relay_directory_hold_elapsed(since_ms: i64, now_ms: i64, hold_period_ms: i64) -> bool {
    nostr::relay_directory_hold_elapsed(since_ms, now_ms, hold_period_ms)
}

#[uniffi::export]
pub fn nostr_decide_remote_relay_directory_csv(
    csv_bytes: Vec<u8>,
    policy: RelayDirectoryValidationPolicyRecord,
    baselines: Vec<Vec<GeoRelayEntry>>,
    held: Option<HeldRelayDirectoryRecord>,
    now_ms: i64,
    hold_period_ms: i64,
) -> RemoteRelayDirectoryDecisionFfi {
    let core_policy: nostr::RelayDirectoryValidationPolicy = policy.into();
    let core_baselines: Vec<Vec<nostr::GeoRelayEntry>> =
        baselines.into_iter().map(to_core_geo_relays).collect();
    let core_held = held.map(|h| nostr::HeldRelayDirectory {
        relays: to_core_geo_relays(h.relays),
        since_ms: h.since_ms,
    });
    match nostr::decide_remote_relay_directory_csv(
        &csv_bytes,
        &core_policy,
        &core_baselines,
        core_held.as_ref(),
        now_ms,
        hold_period_ms,
    ) {
        nostr::RemoteRelayDirectoryDecision::Reject => RemoteRelayDirectoryDecisionFfi::Reject,
        nostr::RemoteRelayDirectoryDecision::Accept(relays) => {
            RemoteRelayDirectoryDecisionFfi::Accept {
                relays: from_core_geo_relays(relays),
            }
        }
        nostr::RemoteRelayDirectoryDecision::Hold { relays, since_ms } => {
            RemoteRelayDirectoryDecisionFfi::Hold {
                relays: from_core_geo_relays(relays),
                since_ms,
            }
        }
    }
}
