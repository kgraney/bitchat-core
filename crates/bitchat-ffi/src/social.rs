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
    let req_i = |k: &str| {
        v.get(k)
            .and_then(Value::as_i64)
            .ok_or_else(|| NostrError::InvalidJson {
                reason: format!("missing or non-integer {k}"),
            })
    };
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
                req_i("created_at_secs")?,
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
                    reply_author_pubkey: v
                        .get("reply_author_pubkey")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                }
            });
            let mut attachments = Vec::new();
            if let Some(arr) = v.get("attachments").and_then(Value::as_array) {
                for item in arr {
                    let obj = item.as_object().ok_or_else(|| NostrError::InvalidJson {
                        reason: "attachment must be object".into(),
                    })?;
                    let url = obj
                        .get("url")
                        .and_then(Value::as_str)
                        .ok_or_else(|| NostrError::InvalidJson {
                            reason: "attachment missing url".into(),
                        })?
                        .to_owned();
                    let mime_type = obj
                        .get("mime_type")
                        .and_then(Value::as_str)
                        .ok_or_else(|| NostrError::InvalidJson {
                            reason: "attachment missing mime_type".into(),
                        })?
                        .to_owned();
                    let sha256_hex = obj
                        .get("sha256_hex")
                        .and_then(Value::as_str)
                        .ok_or_else(|| NostrError::InvalidJson {
                            reason: "attachment missing sha256_hex".into(),
                        })?
                        .to_owned();
                    let size_bytes = match obj.get("size_bytes") {
                        None | Some(Value::Null) => None,
                        Some(val) => Some(
                            val.as_u64()
                                .and_then(|n| u32::try_from(n).ok())
                                .ok_or_else(|| NostrError::InvalidJson {
                                    reason: "invalid attachment size_bytes".into(),
                                })?,
                        ),
                    };
                    let dimensions = obj
                        .get("dimensions")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    attachments.push(nostr::PlaceFeedMediaAttachment {
                        url,
                        mime_type,
                        sha256_hex,
                        size_bytes,
                        dimensions,
                    });
                }
            }
            let expires_at_secs = match v.get("expires_at_secs") {
                None | Some(Value::Null) => None,
                Some(val) => Some(val.as_i64().ok_or_else(|| NostrError::InvalidJson {
                    reason: "invalid expires_at_secs".into(),
                })?),
            };
            let event = nostr::create_public_text_note(
                s("content"),
                s("signing_privkey_hex"),
                v.get("nickname").and_then(Value::as_str),
                expires_at_secs,
                reply_ref.as_ref(),
                &attachments,
                req_i("created_at_secs")?,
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
            let now_secs = req_i("now_secs")?;
            let mut live_timers: HashMap<String, proto::DisappearingTimer> = HashMap::new();
            if let Some(obj) = v.get("live_timers").and_then(Value::as_object) {
                for (peer, val) in obj {
                    let timer = if let Some(code) = val.as_u64() {
                        let c = u8::try_from(code).map_err(|_| NostrError::InvalidJson {
                            reason: "invalid timer code".into(),
                        })?;
                        parse_timer_code(c)
                    } else if let Some(label) = val.as_str() {
                        match label {
                            "days7" => proto::DisappearingTimer::Days7,
                            "hours24" => proto::DisappearingTimer::Hours24,
                            "ephemeral" => proto::DisappearingTimer::Ephemeral,
                            "off" => proto::DisappearingTimer::Off,
                            _ => {
                                return Err(NostrError::InvalidJson {
                                    reason: "invalid timer label".into(),
                                })
                            }
                        }
                    } else {
                        return Err(NostrError::InvalidJson {
                            reason: "invalid live_timers value".into(),
                        });
                    };
                    live_timers.insert(peer.clone(), timer);
                }
            }
            let result = match v.get("disk_json").and_then(Value::as_str) {
                Some(disk_raw) => {
                    let disk =
                        proto::HistorySnapshot::from_json_str(disk_raw).ok_or_else(|| {
                            NostrError::InvalidJson {
                                reason: "invalid disk HistorySnapshot".into(),
                            }
                        })?;
                    proto::merge_history_snapshots(Some(&disk), &live, &live_timers, now_secs)
                }
                None => proto::merge_history_snapshots(None, &live, &live_timers, now_secs),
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
                let mut followed_by_geohash: BTreeMap<String, Vec<String>> = BTreeMap::new();
                if let Some(obj) = v.get("followed_by_geohash").and_then(Value::as_object) {
                    for (gh, arr) in obj {
                        if let Some(list) = arr.as_array() {
                            followed_by_geohash.insert(
                                gh.clone(),
                                list.iter()
                                    .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                                    .collect(),
                            );
                        }
                    }
                }
                let plan = guard.update_sources(
                    &to_list("bookmarks"),
                    &to_list("followed_pubkeys"),
                    &followed_by_geohash,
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
                let mut geo_map = Map::new();
                for (gh, authors) in plan.geo_follow_authors {
                    geo_map.insert(
                        gh,
                        Value::Array(authors.into_iter().map(Value::String).collect()),
                    );
                }
                out.insert("geo_follow_authors".into(), Value::Object(geo_map));
            }
            "ingest_following_event" => {
                let Some(now_secs) = v.get("now_secs").and_then(Value::as_i64) else {
                    return r#"{"ok":false}"#.to_string();
                };
                let ok = nostr::NostrEvent::from_json(s("event_json"))
                    .is_ok_and(|ev| guard.ingest_following_event(&ev, now_secs));
                out.insert("ok".into(), Value::Bool(ok));
            }
            "mark_deleted" => {
                guard.mark_deleted(s("event_id"));
                out.insert("ok".into(), Value::Bool(true));
            }
            "rebuild_items" => {
                let Some(now_secs) = v.get("now_secs").and_then(Value::as_i64) else {
                    return r#"{"ok":false}"#.to_string();
                };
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
                        if let Some(nick) = item.note.nickname {
                            im.insert("nickname".into(), Value::String(nick));
                        }
                        if !item.note.geohash.is_empty() {
                            im.insert("geohash".into(), Value::String(item.note.geohash));
                        }
                        if let Some(exp) = item.note.expires_at_secs {
                            im.insert("expires_at_secs".into(), Value::from(exp));
                        }
                        im.insert("is_urgent".into(), Value::Bool(item.note.is_urgent));
                        if let Some(root) = item.note.root_event_id {
                            im.insert("root_event_id".into(), Value::String(root));
                        }
                        if let Some(rep) = item.note.reply_to_event_id {
                            im.insert("reply_to_event_id".into(), Value::String(rep));
                        }
                        let atts: Vec<Value> = item
                            .note
                            .attachments
                            .into_iter()
                            .map(|a| {
                                let mut am = Map::new();
                                am.insert("url".into(), Value::String(a.url));
                                am.insert("mime_type".into(), Value::String(a.mime_type));
                                am.insert("sha256_hex".into(), Value::String(a.sha256_hex));
                                if let Some(sz) = a.size_bytes {
                                    am.insert("size_bytes".into(), Value::from(sz));
                                }
                                if let Some(dim) = a.dimensions {
                                    am.insert("dimensions".into(), Value::String(dim));
                                }
                                Value::Object(am)
                            })
                            .collect();
                        im.insert("attachments".into(), Value::Array(atts));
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
                let Some(code) = v
                    .get("timer_code")
                    .and_then(Value::as_u64)
                    .and_then(|c| u8::try_from(c).ok())
                    .filter(|&c| c <= 3)
                else {
                    return r#"{"ok":false}"#.to_string();
                };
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
                let Some(deleted_at) = v.get("deleted_at_secs").and_then(Value::as_i64) else {
                    return r#"{"ok":false}"#.to_string();
                };
                // Single-message deletion MUST NOT pass `&[peer_id]` as thread-wide `keys`,
                // which would set `deleted_before_by_key[peer_id]` and wipe all older messages.
                if let Some(tid) = proto::scoped_nostr_thread_id(&peer_id) {
                    guard.record_deleted_private_messages(
                        &[],
                        &[proto::ThreadTombstone {
                            thread_id: tid.to_string(),
                            message_id,
                        }],
                        &[],
                        deleted_at,
                    );
                } else {
                    guard.record_deleted_private_messages(&[message_id], &[], &[], deleted_at);
                }
            }
            "clear_thread" => {
                let Some(deleted_at) = v.get("deleted_at_secs").and_then(Value::as_i64) else {
                    return r#"{"ok":false}"#.to_string();
                };
                let mut keys: Vec<String> = v
                    .get("cutoff_keys")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                let peer_id = s("peer_id");
                if !peer_id.is_empty() && !keys.iter().any(|k| k == peer_id) {
                    keys.push(peer_id.to_owned());
                }
                guard.record_deleted_private_messages(&[], &[], &keys, deleted_at);
            }
            "is_deleted" => {
                let Some(timestamp_secs) = v.get("timestamp_secs").and_then(Value::as_i64) else {
                    return r#"{"ok":false}"#.to_string();
                };
                out.insert(
                    "deleted".into(),
                    Value::Bool(guard.is_deleted_private_message(
                        s("message_id"),
                        s("peer_id"),
                        v.get("sender_pubkey").and_then(Value::as_str),
                        timestamp_secs,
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
