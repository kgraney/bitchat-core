use std::collections::BTreeMap;
use std::sync::Mutex;

use bitchat_nostr as nostr;

use crate::nostr::{NostrDeduplicationStats, NostrError, NostrEvent};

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
