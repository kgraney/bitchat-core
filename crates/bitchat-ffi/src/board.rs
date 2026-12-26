use std::sync::Mutex;

use bitchat_crypto as crypto;
use bitchat_protocol as proto;
use bitchat_wire as wire;
use serde_json::{Map, Value};

use crate::WireError;

fn post_to_value(p: &wire::BoardPostPacket) -> Value {
    let mut m = Map::new();
    m.insert("kind".into(), Value::String("post".into()));
    m.insert("post_id_hex".into(), Value::String(hex::encode(p.post_id)));
    m.insert("geohash".into(), Value::String(p.geohash.clone()));
    m.insert("content".into(), Value::String(p.content.clone()));
    m.insert(
        "author_signing_key_hex".into(),
        Value::String(hex::encode(p.author_signing_key)),
    );
    m.insert(
        "author_nickname".into(),
        Value::String(p.author_nickname.clone()),
    );
    m.insert("created_at_ms".into(), Value::from(p.created_at_ms));
    m.insert("expires_at_ms".into(), Value::from(p.expires_at_ms));
    m.insert("flags".into(), Value::from(p.flags));
    m.insert("is_urgent".into(), Value::from(p.is_urgent()));
    m.insert(
        "signature_hex".into(),
        Value::String(hex::encode(p.signature)),
    );
    Value::Object(m)
}

/// Zero-copy urgency bit sniff for relay priority decisions.
#[uniffi::export]
pub fn board_wire_urgent_flag(data: Vec<u8>) -> bool {
    wire::board_wire_urgent_flag(&data)
}

/// Computes relay TTL with urgent `BoardPost` headroom (giving urgent posts `Announce` TTL).
#[uniffi::export]
pub fn protocol_compute_relay_ttl_with_urgency(
    packet_type: u8,
    incoming_ttl: u8,
    has_recipient: bool,
    is_urgent: bool,
    network_size: u32,
) -> Option<u8> {
    let msg_type = wire::MessageType::from_u8(packet_type)?;
    proto::compute_relay_ttl_with_urgency(
        msg_type,
        incoming_ttl,
        has_recipient,
        is_urgent,
        network_size as usize,
    )
}

/// Bulletin-board wire signing & verification dispatcher (`op`: `"sign_post"`, `"sign_tombstone"`,
/// `"decode_verify"`). Binary fields are lowercase hex strings in JSON.
#[uniffi::export]
pub fn board_wire_op_json(op: String, input_json: String) -> Result<String, WireError> {
    let v: Value = serde_json::from_str(&input_json).map_err(|_| WireError::InvalidPayload {
        reason: "invalid JSON".into(),
    })?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
    let err = |reason: &str| WireError::InvalidPayload {
        reason: reason.into(),
    };
    let req_u = |k: &str| {
        v.get(k)
            .and_then(Value::as_u64)
            .ok_or_else(|| err("missing or non-integer timestamp"))
    };
    match op.as_str() {
        "sign_post" => {
            let id: [u8; wire::BOARD_POST_ID_LEN] = hex::decode(s("post_id_hex"))
                .map_err(|_| err("bad post_id_hex"))?
                .try_into()
                .map_err(|_| err("bad post_id len"))?;
            let sk = hex::decode(s("signing_private_key_hex"))
                .map_err(|_| err("bad signing_private_key_hex"))?;
            let flags = if v.get("is_urgent").and_then(Value::as_bool).unwrap_or(false) {
                wire::BOARD_URGENT_FLAG
            } else {
                0
            };
            let post = crypto::sign_board_post(
                id,
                s("geohash").to_owned(),
                s("content").to_owned(),
                s("author_nickname").to_owned(),
                req_u("created_at_ms")?,
                req_u("expires_at_ms")?,
                flags,
                &sk,
            )
            .map_err(|_| err("sign_board_post failed"))?;
            let bytes = wire::BoardWire::Post(post).encode()?;
            let mut out = Map::new();
            out.insert("wire_hex".into(), Value::String(hex::encode(bytes)));
            Ok(Value::Object(out).to_string())
        }
        "sign_tombstone" => {
            let id: [u8; wire::BOARD_POST_ID_LEN] = hex::decode(s("post_id_hex"))
                .map_err(|_| err("bad post_id_hex"))?
                .try_into()
                .map_err(|_| err("bad post_id len"))?;
            let sk = hex::decode(s("signing_private_key_hex"))
                .map_err(|_| err("bad signing_private_key_hex"))?;
            let tomb = crypto::sign_board_tombstone(id, req_u("deleted_at_ms")?, &sk)
                .map_err(|_| err("sign_board_tombstone failed"))?;
            let bytes = wire::BoardWire::Tombstone(tomb).encode()?;
            let mut out = Map::new();
            out.insert("wire_hex".into(), Value::String(hex::encode(bytes)));
            Ok(Value::Object(out).to_string())
        }
        "decode_verify" => {
            let data = hex::decode(s("wire_hex")).map_err(|_| err("bad wire_hex"))?;
            let decoded = wire::BoardWire::decode(&data)?;
            if !crypto::verify_board_wire(&decoded) {
                return Err(err("invalid board signature"));
            }
            let val = match &decoded {
                wire::BoardWire::Post(p) => post_to_value(p),
                wire::BoardWire::Tombstone(t) => {
                    let mut m = Map::new();
                    m.insert("kind".into(), Value::String("tombstone".into()));
                    m.insert("post_id_hex".into(), Value::String(hex::encode(t.post_id)));
                    m.insert(
                        "author_signing_key_hex".into(),
                        Value::String(hex::encode(t.author_signing_key)),
                    );
                    m.insert("deleted_at_ms".into(), Value::from(t.deleted_at_ms));
                    m.insert(
                        "signature_hex".into(),
                        Value::String(hex::encode(t.signature)),
                    );
                    Value::Object(m)
                }
            };
            Ok(val.to_string())
        }
        _ => Err(err("unknown board op")),
    }
}

#[derive(Default, uniffi::Object)]
pub struct BoardStore {
    inner: Mutex<proto::BoardStore>,
}

#[uniffi::export]
impl BoardStore {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    /// Drives the Bulletin Board store (`op`: `"ingest_raw_packet"`, `"active_posts"`, `"wipe"`).
    pub fn command_json(&self, req_json: String) -> String {
        let Ok(v) = serde_json::from_str::<Value>(&req_json) else {
            return r#"{"ok":false}"#.to_string();
        };
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let mut guard = self.inner.lock().unwrap();
        let mut out = Map::new();
        match s("op") {
            "ingest_raw_packet" => {
                let Some(now_ms) = v.get("now_ms").and_then(Value::as_u64) else {
                    return r#"{"ok":false}"#.to_string();
                };
                let Ok(raw_packet) = hex::decode(s("raw_packet_hex")) else {
                    return r#"{"ok":false}"#.to_string();
                };
                let Ok(packet) = wire::decode(&raw_packet) else {
                    return r#"{"ok":false}"#.to_string();
                };
                if packet.packet_type != wire::MessageType::BoardPost.as_u8() {
                    return r#"{"ok":false}"#.to_string();
                }
                let Ok(decoded) = wire::BoardWire::decode(&packet.payload) else {
                    return r#"{"ok":false}"#.to_string();
                };
                let status = if !crypto::verify_board_wire(&decoded) {
                    "rejected"
                } else {
                    match guard.ingest_verified(decoded, packet, raw_packet, now_ms).0 {
                        proto::BoardIngestResult::Accepted => "accepted",
                        proto::BoardIngestResult::Duplicate => "duplicate",
                        proto::BoardIngestResult::Rejected => "rejected",
                    }
                };
                out.insert("ok".into(), Value::Bool(true));
                out.insert("result".into(), Value::String(status.into()));
            }
            "active_posts" => {
                let Some(now_ms) = v.get("now_ms").and_then(Value::as_u64) else {
                    return r#"{"ok":false}"#.to_string();
                };
                let posts = match v.get("geohash").and_then(Value::as_str) {
                    Some(gh) => guard.posts_for_geohash(gh, now_ms),
                    None => guard.all_posts(now_ms),
                };
                out.insert("ok".into(), Value::Bool(true));
                out.insert(
                    "posts".into(),
                    Value::Array(posts.iter().map(post_to_value).collect()),
                );
            }
            "wipe" => {
                guard.wipe();
                out.insert("ok".into(), Value::Bool(true));
            }
            _ => {
                out.insert("ok".into(), Value::Bool(false));
            }
        }
        Value::Object(out).to_string()
    }
}
