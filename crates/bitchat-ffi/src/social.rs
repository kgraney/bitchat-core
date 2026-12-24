use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use bitchat_nostr as nostr;
use bitchat_protocol as proto;
use serde_json::{Map, Value};

use crate::nostr::NostrError;

fn parse_timer_code(raw: u8) -> proto::DisappearingTimer {
    match raw {
        1 => proto::DisappearingTimer::Days7,
        2 => proto::DisappearingTimer::Hours24,
        3 => proto::DisappearingTimer::Ephemeral,
        _ => proto::DisappearingTimer::Off,
    }
}

fn timer_to_code(timer: proto::DisappearingTimer) -> u8 {
    match timer {
        proto::DisappearingTimer::Off => 0,
        proto::DisappearingTimer::Days7 => 1,
        proto::DisappearingTimer::Hours24 => 2,
        proto::DisappearingTimer::Ephemeral => 3,
    }
}

/// Nostr social & history snapshot reconciliation dispatcher (`op`: `"create_profile_metadata"`,
/// `"parse_profile_metadata"`, `"create_public_text_note"`, `"reconcile_history_snapshots"`).
#[uniffi::export]
pub fn social_and_history_op_json(op: String, input_json: String) -> Result<String, NostrError> {
    let v: Value = serde_json::from_str(&input_json).map_err(|e| NostrError::InvalidJson {
        reason: e.to_string(),
    })?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
    let i = |k: &str| v.get(k).and_then(Value::as_i64).unwrap_or(0);
    match op.as_str() {
        "create_profile_metadata" => {
            let profile = v
                .get("metadata")
                .and_then(nostr::ProfileMetadata::from_json_value)
                .ok_or_else(|| NostrError::InvalidJson {
                    reason: "invalid profile metadata".into(),
                })?;
            let event = nostr::create_metadata_event(
                &profile,
                s("signing_privkey_hex"),
                i("created_at_secs"),
            )?;
            event.to_json().map_err(Into::into)
        }
        "parse_profile_metadata" => {
            let event = nostr::NostrEvent::from_json(s("event_json"))?;
            let Some(profile) = nostr::parse_metadata_event(&event) else {
                return Ok("null".to_string());
            };
            serde_json::to_string(&profile).map_err(|e| NostrError::InvalidJson {
                reason: e.to_string(),
            })
        }
        "create_public_text_note" => {
            let reply_ref = v.get("reply_root_id").and_then(Value::as_str).map(|root| {
                nostr::PlaceFeedThreadReference {
                    root_event_id: root.to_owned(),
                    reply_event_id: v
                        .get("reply_parent_id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    reply_author_pubkey: None,
                }
            });
            let event = nostr::create_public_text_note(
                s("content"),
                s("signing_privkey_hex"),
                v.get("nickname").and_then(Value::as_str),
                v.get("expires_at_secs").and_then(Value::as_i64),
                reply_ref.as_ref(),
                &[],
                i("created_at_secs"),
            )?;
            event.to_json().map_err(Into::into)
        }
        "reconcile_history_snapshots" => {
            let live_raw = s("live_json");
            let live = proto::HistorySnapshot::from_json_str(live_raw).ok_or_else(|| {
                NostrError::InvalidJson {
                    reason: "invalid live HistorySnapshot".into(),
                }
            })?;
            let now_secs = i("now_secs");
            let result = match v.get("disk_json").and_then(Value::as_str) {
                Some(disk_raw) => {
                    let disk =
                        proto::HistorySnapshot::from_json_str(disk_raw).ok_or_else(|| {
                            NostrError::InvalidJson {
                                reason: "invalid disk HistorySnapshot".into(),
                            }
                        })?;
                    proto::merge_history_snapshots(Some(&disk), &live, &HashMap::new(), now_secs)
                }
                None => proto::prune_history_snapshot(&live, now_secs),
            };
            let snap_val =
                serde_json::to_value(&result.snapshot).map_err(|e| NostrError::InvalidJson {
                    reason: e.to_string(),
                })?;
            let orphans = Value::Array(
                result
                    .orphaned_remote_media
                    .into_iter()
                    .map(|d| Value::String(d.url))
                    .collect(),
            );
            let mut out = Map::new();
            out.insert("snapshot".into(), snap_val);
            out.insert("orphaned_remote_media_urls".into(), orphans);
            Ok(Value::Object(out).to_string())
        }
        _ => Err(NostrError::InvalidEvent {
            reason: "unknown social/history op".into(),
        }),
    }
}

#[derive(Default, uniffi::Object)]
pub struct HomeFeedSession {
    inner: Mutex<nostr::HomeFeedSession>,
}

#[uniffi::export]
impl HomeFeedSession {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    /// Drives `HomeFeedSession` (`op`: `"update_sources"`, `"ingest_following_event"`,
    /// `"mark_deleted"`, `"rebuild_items"`).
    pub fn command_json(&self, req_json: String) -> String {
        let Ok(v) = serde_json::from_str::<Value>(&req_json) else {
            return r#"{"ok":false}"#.to_string();
        };
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let mut guard = self.inner.lock().unwrap();
        let mut out = Map::new();
        match s("op") {
            "update_sources" => {
                let to_list = |k: &str| -> Vec<String> {
                    v.get(k)
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                                .collect()
                        })
                        .unwrap_or_default()
                };
                let plan = guard.update_sources(
                    &to_list("bookmarks"),
                    &to_list("followed_pubkeys"),
                    &BTreeMap::new(),
                    v.get("own_public_hex").and_then(Value::as_str),
                );
                out.insert("ok".into(), Value::Bool(true));
                out.insert(
                    "bookmarks".into(),
                    Value::Array(plan.bookmarks.into_iter().map(Value::String).collect()),
                );
                out.insert(
                    "default_relay_authors".into(),
                    Value::Array(
                        plan.default_relay_authors
                            .into_iter()
                            .map(Value::String)
                            .collect(),
                    ),
                );
            }
            "ingest_following_event" => {
                let now_secs = v.get("now_secs").and_then(Value::as_i64).unwrap_or(0);
                let ok = nostr::NostrEvent::from_json(s("event_json"))
                    .is_ok_and(|ev| guard.ingest_following_event(&ev, now_secs));
                out.insert("ok".into(), Value::Bool(ok));
            }
            "mark_deleted" => {
                guard.mark_deleted(s("event_id"));
                out.insert("ok".into(), Value::Bool(true));
            }
            "rebuild_items" => {
                let now_secs = v.get("now_secs").and_then(Value::as_i64).unwrap_or(0);
                let built = guard.rebuild_items(&[], now_secs);
                let items: Vec<Value> = built
                    .items
                    .into_iter()
                    .map(|item| {
                        let mut im = Map::new();
                        im.insert("id".into(), Value::String(item.note.id));
                        im.insert("pubkey".into(), Value::String(item.note.pubkey));
                        im.insert("content".into(), Value::String(item.note.content));
                        im.insert(
                            "created_at_secs".into(),
                            Value::from(item.note.created_at_secs),
                        );
                        im.insert(
                            "is_from_followed_author".into(),
                            Value::Bool(item.is_from_followed_author),
                        );
                        Value::Object(im)
                    })
                    .collect();
                let batches: Vec<Value> = built
                    .profile_fetch_batches
                    .into_iter()
                    .map(|b| Value::Array(b.into_iter().map(Value::String).collect()))
                    .collect();
                out.insert("ok".into(), Value::Bool(true));
                out.insert("items".into(), Value::Array(items));
                out.insert("profile_fetch_batches".into(), Value::Array(batches));
            }
            _ => {
                out.insert("ok".into(), Value::Bool(false));
            }
        }
        Value::Object(out).to_string()
    }
}

#[derive(Default, uniffi::Object)]
pub struct HistoryPolicyState {
    inner: Mutex<proto::HistoryPolicyState>,
}

#[uniffi::export]
impl HistoryPolicyState {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    /// Drives disappearing-message / tombstone policy (`op`: `"set_load_state"`, `"set_timer"`,
    /// `"timer_for"`, `"migrate_timer"`, `"requires_memory_only_media"`, `"record_deleted"`,
    /// `"is_deleted"`).
    pub fn command_json(&self, req_json: String) -> String {
        let Ok(v) = serde_json::from_str::<Value>(&req_json) else {
            return r#"{"ok":false}"#.to_string();
        };
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let mut guard = self.inner.lock().unwrap();
        let mut out = Map::new();
        out.insert("ok".into(), Value::Bool(true));
        match s("op") {
            "set_load_state" => {
                guard.set_load_state(
                    v.get("in_flight").and_then(Value::as_bool).unwrap_or(false),
                    v.get("unavailable")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                );
            }
            "set_timer" => {
                let code = v.get("timer_code").and_then(Value::as_u64).unwrap_or(0) as u8;
                out.insert(
                    "became_ephemeral".into(),
                    Value::Bool(guard.set_timer(s("peer_id"), parse_timer_code(code))),
                );
            }
            "timer_for" => {
                out.insert(
                    "timer_code".into(),
                    Value::from(timer_to_code(guard.timer_for(s("peer_id")))),
                );
            }
            "migrate_timer" => {
                out.insert(
                    "became_ephemeral".into(),
                    Value::Bool(guard.migrate_timer(s("old_peer_id"), s("new_peer_id"))),
                );
            }
            "requires_memory_only_media" => {
                out.insert(
                    "requires_memory_only_media".into(),
                    Value::Bool(guard.requires_memory_only_media(s("peer_id"))),
                );
            }
            "record_deleted" => {
                let peer_id = s("peer_id").to_string();
                let message_id = s("message_id").to_string();
                let deleted_at = v
                    .get("deleted_at_secs")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if let Some(tid) = proto::scoped_nostr_thread_id(&peer_id) {
                    guard.record_deleted_private_messages(
                        &[],
                        &[proto::ThreadTombstone {
                            thread_id: tid.to_string(),
                            message_id,
                        }],
                        &[peer_id],
                        deleted_at,
                    );
                } else {
                    guard.record_deleted_private_messages(
                        &[message_id],
                        &[],
                        &[peer_id],
                        deleted_at,
                    );
                }
            }
            "is_deleted" => {
                out.insert(
                    "deleted".into(),
                    Value::Bool(guard.is_deleted_private_message(
                        s("message_id"),
                        s("peer_id"),
                        v.get("sender_pubkey").and_then(Value::as_str),
                        v.get("timestamp_secs").and_then(Value::as_i64).unwrap_or(0),
                    )),
                );
            }
            _ => {
                out.insert("ok".into(), Value::Bool(false));
            }
        }
        Value::Object(out).to_string()
    }
}
