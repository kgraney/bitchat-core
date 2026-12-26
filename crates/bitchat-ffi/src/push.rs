use bitchat_nostr as nostr;
use serde_json::{Map, Value};

use crate::nostr::NostrError;

/// Unified Zero-Knowledge Push Gateway & Inline Push Decryptor dispatcher
/// (`op`: `"blinded_wake_tag"`, `"nip98_header"`, `"register"`, `"unregister"`,
/// `"panic_revoke"`, `"decrypt_gift_wrap"`, `"sanitize_preview"`, `"seal_metadata"`,
/// `"open_metadata"`).
#[uniffi::export]
pub fn push_op_json(op: String, params_json: String) -> Result<String, NostrError> {
    let v: Value = serde_json::from_str(&params_json).map_err(|e| NostrError::InvalidJson {
        reason: e.to_string(),
    })?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
    let b = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
    let req_i = |k: &str| {
        v.get(k)
            .and_then(Value::as_i64)
            .ok_or_else(|| NostrError::InvalidJson {
                reason: format!("missing or non-integer {k}"),
            })
    };
    let mut out = Map::new();

    match op.as_str() {
        "blinded_wake_tag" => {
            let arr: [u8; 32] = hex::decode(s("nostr_privkey_hex").trim())
                .map_err(|_| NostrError::InvalidPrivateKey)?
                .try_into()
                .map_err(|_| NostrError::InvalidPrivateKey)?;
            out.insert(
                "wake_tag".into(),
                Value::String(nostr::blinded_wake_tag(&arr, req_i("unix_secs")?)),
            );
        }
        "nip98_header" => {
            let body = v.get("body").and_then(Value::as_str).map(str::as_bytes);
            let auth = nostr::build_nip98_auth_header(
                s("url"),
                s("method"),
                body,
                s("nostr_privkey_hex"),
                req_i("created_at_secs")?,
            )?;
            out.insert("authorization_header".into(), Value::String(auth));
        }
        "register" => {
            let req = nostr::build_push_register_request(
                s("gateway_url"),
                b("allow_onion"),
                s("platform"),
                s("device_token_hex"),
                s("bundle_id"),
                b("sandbox"),
                b("silent_only"),
                s("nostr_privkey_hex"),
                req_i("now_secs")?,
            )?;
            out.insert("url".into(), Value::String(req.url));
            out.insert("method".into(), Value::String(req.method));
            out.insert(
                "authorization_header".into(),
                Value::String(req.authorization_header),
            );
            out.insert("body_json".into(), Value::String(req.body_json));
        }
        "unregister" => {
            let req = nostr::build_push_unregister_request(
                s("gateway_url"),
                b("allow_onion"),
                s("device_token_hex"),
                s("nostr_privkey_hex"),
                req_i("now_secs")?,
            )?;
            out.insert("url".into(), Value::String(req.url));
            out.insert("method".into(), Value::String(req.method));
            out.insert(
                "authorization_header".into(),
                Value::String(req.authorization_header),
            );
            out.insert("body_json".into(), Value::String(req.body_json));
        }
        "panic_revoke" => {
            if let Some(plan) = nostr::prepare_panic_revocation(
                s("gateway_url"),
                b("tor_enabled"),
                s("device_token_hex"),
                s("nostr_privkey_hex"),
                req_i("now_secs")?,
            ) {
                out.insert("suppressed".into(), Value::Bool(false));
                out.insert("url".into(), Value::String(plan.request.url));
                out.insert("method".into(), Value::String(plan.request.method));
                out.insert(
                    "authorization_header".into(),
                    Value::String(plan.request.authorization_header),
                );
                out.insert("body_json".into(), Value::String(plan.request.body_json));
            } else {
                out.insert("suppressed".into(), Value::Bool(true));
            }
        }
        "decrypt_gift_wrap" => {
            if let Some(dm) = nostr::decrypt_and_classify_push_gift_wrap(
                s("ephemeral_pubkey_hex"),
                s("ciphertext"),
                s("recipient_privkey_hex"),
                req_i("now_secs")?,
            ) {
                out.insert("ok".into(), Value::Bool(true));
                out.insert(
                    "recipient_pubkey_hex".into(),
                    Value::String(dm.recipient_pubkey_hex),
                );
                out.insert(
                    "sender_pubkey_hex".into(),
                    Value::String(dm.sender_pubkey_hex),
                );
                if let Some(id) = dm.rumor_id {
                    out.insert("rumor_id".into(), Value::String(id));
                }
                if let Some(id) = dm.embedded_message_id {
                    out.insert("embedded_message_id".into(), Value::String(id));
                }
                if let Some(ts) = dm.created_at {
                    out.insert("created_at".into(), Value::from(ts));
                }
                if let Some(fc) = dm.full_content {
                    out.insert("full_content".into(), Value::String(fc));
                }
                if let Some(pv) = dm.preview_text {
                    out.insert("preview_text".into(), Value::String(pv));
                }
                out.insert(
                    "is_silent_control".into(),
                    Value::Bool(dm.is_silent_control),
                );
                out.insert(
                    "is_bitchat_embedded".into(),
                    Value::Bool(dm.is_bitchat_embedded),
                );
                out.insert("is_legacy_v2".into(), Value::Bool(dm.is_legacy_v2));
                out.insert("is_group_message".into(), Value::Bool(dm.is_group_message));
            } else {
                out.insert("ok".into(), Value::Bool(false));
            }
        }
        "sanitize_preview" => {
            out.insert(
                "preview".into(),
                Value::String(nostr::sanitize_push_preview(s("raw"))),
            );
        }
        "seal_metadata" => {
            let meta = v
                .get("metadata")
                .and_then(nostr::SealedExtensionMetadata::from_json_value)
                .ok_or_else(|| NostrError::InvalidJson {
                    reason: "invalid metadata".into(),
                })?;
            let priv_arr: [u8; 32] = hex::decode(s("nostr_privkey_hex").trim())
                .map_err(|_| NostrError::InvalidPrivateKey)?
                .try_into()
                .map_err(|_| NostrError::InvalidPrivateKey)?;
            let nonce_arr: [u8; 12] = hex::decode(s("nonce_hex").trim())
                .map_err(|_| NostrError::CryptographicFailure)?
                .try_into()
                .map_err(|_| NostrError::CryptographicFailure)?;
            let sealed = nostr::seal_push_metadata(&meta, &priv_arr, nonce_arr)
                .ok_or(NostrError::CryptographicFailure)?;
            out.insert("sealed_hex".into(), Value::String(hex::encode(sealed)));
        }
        "open_metadata" => {
            let priv_arr: [u8; 32] = hex::decode(s("nostr_privkey_hex").trim())
                .map_err(|_| NostrError::InvalidPrivateKey)?
                .try_into()
                .map_err(|_| NostrError::InvalidPrivateKey)?;
            let sealed = hex::decode(s("sealed_hex").trim())
                .map_err(|_| NostrError::CryptographicFailure)?;
            let meta = nostr::open_push_metadata(&sealed, &priv_arr)
                .ok_or(NostrError::CryptographicFailure)?;
            return serde_json::to_string(&meta).map_err(|e| NostrError::InvalidJson {
                reason: e.to_string(),
            });
        }
        _ => {
            return Err(NostrError::InvalidEvent {
                reason: "unknown push op".into(),
            })
        }
    }
    Ok(Value::Object(out).to_string())
}
