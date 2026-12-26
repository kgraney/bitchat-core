//! Zero-knowledge background push gateway codecs, blinded rotating wake tags, NIP-98 HTTP auth,
//! fail-closed panic revocation planning, inline NIP-17 `gw` push decryption/classification,
//! lock-screen preview sanitization (with Cashu bearer-token redaction), and sealed extension
//! metadata (`BCM1`) matching iOS `PushWakeupService.swift` and `NotificationServiceProcessor.swift`.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bitchat_wire::{MessageType, NoisePayloadType, PrivateMessagePacket};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::embedded::decode_embedded_bitchat;
use crate::error::NostrError;
use crate::event::{EventKind, NostrEvent};
use crate::friend_invite::is_favorite_control_content;
use crate::keys::{decode_hex_32, derive_xonly_public_key_hex};
use crate::legacy_v2::{decrypt_legacy_v2_with_limit, LEGACY_V2_PREFIX};
use crate::nip44;
use crate::relays::validate_remote_https_url_with_options;

type HmacSha256 = Hmac<Sha256>;

pub const PUSH_WAKE_TAG_DOMAIN: &str = "bitchat-push-wake-v1";
pub const PUSH_REGISTRATION_REFRESH_SECS: i64 = 7 * 24 * 60 * 60;
pub const PUSH_MAX_CIPHERTEXT_BYTES: usize = 87_472;
pub const PUSH_MAX_PLAINTEXT_BYTES: usize = 16 * 1024;
pub const PUSH_MAX_RUMOR_LOOKBACK_SECS: i64 = 86_400;
pub const PUSH_MAX_RUMOR_CLOCK_SKEW_SECS: i64 = 900;
pub const PUSH_PREVIEW_MAX_CHARS: usize = 240;
pub const PUSH_MAX_CASHU_PERCENT_DECODE_BYTES: usize = 160_000;
pub const PUSH_BINARY_METADATA_MAGIC: [u8; 4] = [0x42, 0x43, 0x4D, 0x31]; // "BCM1"
pub const PUSH_METADATA_MAX_ITEMS: usize = 100_000;

/// Computes the daily-rotating blinded push wake tag:
/// `HMAC-SHA256(key: nostr_private_key, data: "bitchat-push-wake-v1:<utcDay>")` (lowercase hex).
pub fn blinded_wake_tag(nostr_private_key: &[u8; 32], unix_secs: i64) -> String {
    let day_bucket = unix_secs.div_euclid(86_400);
    let msg = format!("{PUSH_WAKE_TAG_DOMAIN}:{day_bucket}");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(nostr_private_key)
        .expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(msg.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Builds a NIP-98 HTTP auth header (`"Nostr <base64(signed kind 27235 event)>"`) binding
/// the request URL, HTTP method, and (when non-empty) SHA-256 hash of `body`.
pub fn build_nip98_auth_header(
    url: &str,
    method: &str,
    body: Option<&[u8]>,
    signing_privkey_hex: &str,
    created_at_secs: i64,
) -> Result<String, NostrError> {
    let priv_bytes = decode_hex_32(signing_privkey_hex, NostrError::InvalidPrivateKey)?;
    let pubkey_hex = derive_xonly_public_key_hex(signing_privkey_hex)?;
    let mut tags = vec![
        vec!["u".to_string(), url.to_string()],
        vec!["method".to_string(), method.to_ascii_uppercase()],
    ];
    if let Some(bytes) = body {
        if !bytes.is_empty() {
            let hash_hex = hex::encode(Sha256::digest(bytes));
            tags.push(vec!["payload".to_string(), hash_hex]);
        }
    }
    let event = NostrEvent::new(
        pubkey_hex,
        created_at_secs,
        EventKind::HttpAuth.as_u32(),
        tags,
        "",
    );
    let signed = event.sign(&priv_bytes)?;
    let json = signed.to_json()?;
    Ok(format!("Nostr {}", STANDARD.encode(json.as_bytes())))
}

/// Normalizes a user-configured push gateway URL, prepending `https://` if no scheme is present.
pub fn normalize_push_gateway_url(raw: &str, default_url: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return default_url.to_string();
    }
    if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    }
}

/// Validates a push gateway base URL (`https://` public host, or `.onion` when `allow_onion` is true)
/// and returns the canonical URL without trailing slashes.
pub fn validate_push_gateway_url(raw: &str, allow_onion: bool) -> Option<String> {
    let trimmed = raw.trim();
    let validated = validate_remote_https_url_with_options(trimmed, allow_onion)?;
    let parsed = url::Url::parse(&validated).ok()?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    let base = validated.trim_end_matches('/').to_string();
    if base.is_empty() {
        None
    } else {
        Some(base)
    }
}

/// Returns `true` iff the push gateway registration should be refreshed (gateway changed,
/// never synced, clock setback, or `>= 7 days` elapsed).
pub fn push_registration_needs_refresh(
    registered_gateway: &str,
    expected_gateway: &str,
    last_synced_secs: Option<i64>,
    now_secs: i64,
) -> bool {
    let reg = registered_gateway.trim();
    let exp = expected_gateway.trim();
    if reg.is_empty() || !reg.eq_ignore_ascii_case(exp) {
        return true;
    }
    let Some(last) = last_synced_secs else {
        return true;
    };
    let elapsed = i128::from(now_secs) - i128::from(last);
    elapsed < 0 || elapsed >= i128::from(PUSH_REGISTRATION_REFRESH_SECS)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PushRegisterRequest {
    pub platform: String,
    pub token: String,
    pub pubkey: String,
    pub wake_tag: String,
    pub bundle_id: String,
    pub sandbox: bool,
    pub silent_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PushUnregisterRequest {
    pub token: String,
    pub pubkey: String,
}

/// Pre-signed HTTP POST request ready for platform transport execution (holds no private keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignedPushRequest {
    pub url: String,
    pub method: String,
    pub authorization_header: String,
    pub body_json: String,
}

/// Fail-closed post-panic revocation plan (only constructed when Tor is enabled).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanicRevocationPlan {
    pub request: PresignedPushRequest,
    pub tor_enabled: bool,
}

/// Builds a NIP-98 signed `POST <gateway>/v1/register` request.
#[allow(clippy::too_many_arguments)]
pub fn build_push_register_request(
    gateway_url: &str,
    allow_onion: bool,
    platform: &str,
    device_token_hex: &str,
    bundle_id: &str,
    sandbox: bool,
    silent_only: bool,
    nostr_privkey_hex: &str,
    now_secs: i64,
) -> Result<PresignedPushRequest, NostrError> {
    let base =
        validate_push_gateway_url(gateway_url, allow_onion).ok_or(NostrError::InvalidRelayUrl)?;
    if device_token_hex.trim().is_empty() {
        return Err(NostrError::InvalidEvent("empty device token"));
    }
    let priv_bytes = decode_hex_32(nostr_privkey_hex, NostrError::InvalidPrivateKey)?;
    let pubkey = derive_xonly_public_key_hex(nostr_privkey_hex)?;
    let wake_tag = blinded_wake_tag(&priv_bytes, now_secs);
    let endpoint = format!("{base}/v1/register");
    let req_body = PushRegisterRequest {
        platform: platform.to_ascii_lowercase(),
        token: device_token_hex.to_string(),
        pubkey,
        wake_tag,
        bundle_id: bundle_id.to_string(),
        sandbox,
        silent_only,
    };
    let body_json =
        serde_json::to_string(&req_body).map_err(|e| NostrError::InvalidJson(e.to_string()))?;
    let auth = build_nip98_auth_header(
        &endpoint,
        "POST",
        Some(body_json.as_bytes()),
        nostr_privkey_hex,
        now_secs,
    )?;
    Ok(PresignedPushRequest {
        url: endpoint,
        method: "POST".to_string(),
        authorization_header: auth,
        body_json,
    })
}

/// Builds a NIP-98 signed `POST <gateway>/v1/unregister` request.
pub fn build_push_unregister_request(
    gateway_url: &str,
    allow_onion: bool,
    device_token_hex: &str,
    nostr_privkey_hex: &str,
    now_secs: i64,
) -> Result<PresignedPushRequest, NostrError> {
    let base =
        validate_push_gateway_url(gateway_url, allow_onion).ok_or(NostrError::InvalidRelayUrl)?;
    if device_token_hex.trim().is_empty() {
        return Err(NostrError::InvalidEvent("empty device token"));
    }
    let pubkey = derive_xonly_public_key_hex(nostr_privkey_hex)?;
    let endpoint = format!("{base}/v1/unregister");
    let req_body = PushUnregisterRequest {
        token: device_token_hex.to_string(),
        pubkey,
    };
    let body_json =
        serde_json::to_string(&req_body).map_err(|e| NostrError::InvalidJson(e.to_string()))?;
    let auth = build_nip98_auth_header(
        &endpoint,
        "POST",
        Some(body_json.as_bytes()),
        nostr_privkey_hex,
        now_secs,
    )?;
    Ok(PresignedPushRequest {
        url: endpoint,
        method: "POST".to_string(),
        authorization_header: auth,
        body_json,
    })
}

/// Prepares a fail-closed post-panic revocation plan.
///
/// Strictly returns `None` if `tor_enabled` is `false` so panic wipes NEVER leak the wiped
/// pubkey or APNs/FCM token over clearnet.
pub fn prepare_panic_revocation(
    gateway_url: &str,
    tor_enabled: bool,
    device_token_hex: &str,
    nostr_privkey_hex: &str,
    now_secs: i64,
) -> Option<PanicRevocationPlan> {
    if !tor_enabled {
        return None;
    }
    let request = build_push_unregister_request(
        gateway_url,
        true,
        device_token_hex,
        nostr_privkey_hex,
        now_secs,
    )
    .ok()?;
    Some(PanicRevocationPlan {
        request,
        tor_enabled: true,
    })
}

// ---------------------------------------------------------------------------
// Inline Push `gw` Decryptor & Embedded BitChat Classifier
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedPushDm {
    pub recipient_pubkey_hex: String,
    pub sender_pubkey_hex: String,
    pub rumor_id: Option<String>,
    pub embedded_message_id: Option<String>,
    pub created_at: Option<i64>,
    pub full_content: Option<String>,
    pub preview_text: Option<String>,
    pub is_silent_control: bool,
    pub is_bitchat_embedded: bool,
    pub is_legacy_v2: bool,
    pub is_group_message: bool,
}

/// Decrypts and classifies a compact push `gw` `{p: ephemeral_pubkey_hex, c: ciphertext}` payload
/// matching `NotificationServiceProcessor.decryptGiftWrap`.
pub fn decrypt_and_classify_push_gift_wrap(
    ephemeral_pubkey_hex: &str,
    ciphertext: &str,
    recipient_privkey_hex: &str,
    now_secs: i64,
) -> Option<DecryptedPushDm> {
    if ciphertext.len() > PUSH_MAX_CIPHERTEXT_BYTES {
        return None;
    }
    let ephemeral_pub_bytes =
        decode_hex_32(ephemeral_pubkey_hex, NostrError::InvalidPublicKey).ok()?;
    let recipient_priv_bytes =
        decode_hex_32(recipient_privkey_hex, NostrError::InvalidPrivateKey).ok()?;
    let own_pub_hex = derive_xonly_public_key_hex(recipient_privkey_hex).ok()?;
    let outer_is_legacy = ciphertext.starts_with(LEGACY_V2_PREFIX);

    // Layer 1: Gift Wrap (kind 1059) -> Seal (kind 13)
    let seal_json = decrypt_nip17_layer(ciphertext, &recipient_priv_bytes, &ephemeral_pub_bytes)?;
    if seal_json.len() > PUSH_MAX_CIPHERTEXT_BYTES {
        return None;
    }
    let seal_event: NostrEvent = serde_json::from_str(&seal_json).ok()?;
    if seal_event.kind != EventKind::Seal.as_u32()
        || !seal_event.tags.is_empty()
        || seal_event.created_at < 0
        || seal_event.content.len() > PUSH_MAX_CIPHERTEXT_BYTES
        || seal_event.content.starts_with(LEGACY_V2_PREFIX) != outer_is_legacy
        || !seal_event.verify_signature()
    {
        return None;
    }
    let seal_pub_bytes = decode_hex_32(&seal_event.pubkey, NostrError::InvalidPublicKey).ok()?;

    // Layer 2: Seal (kind 13) -> Rumor (kind 14)
    let rumor_json =
        decrypt_nip17_layer(&seal_event.content, &recipient_priv_bytes, &seal_pub_bytes)?;
    if rumor_json.len() > PUSH_MAX_CIPHERTEXT_BYTES {
        return None;
    }
    let rumor_event: NostrEvent = serde_json::from_str(&rumor_json).ok()?;
    if rumor_event.kind != EventKind::DirectMessage.as_u32()
        || rumor_event.sig.is_some()
        || rumor_event.pubkey != seal_event.pubkey
        || !NostrEvent::is_within_inbound_tag_limits(&rumor_event.tags)
        || rumor_event.created_at < 0
    {
        return None;
    }
    let sender_hex = rumor_event.pubkey.clone();
    if !valid_push_rumor_tags(
        &rumor_event.tags,
        outer_is_legacy,
        &own_pub_hex,
        &sender_hex,
    ) {
        return None;
    }

    let age = i128::from(now_secs) - i128::from(rumor_event.created_at);
    if age < -i128::from(PUSH_MAX_RUMOR_CLOCK_SKEW_SECS) {
        return None;
    }

    let computed_rumor_id = rumor_event.compute_event_id_hex().ok()?;
    if !rumor_event.id.is_empty() && rumor_event.id != computed_rumor_id {
        return None;
    }

    if age > i128::from(PUSH_MAX_RUMOR_LOOKBACK_SECS + PUSH_MAX_RUMOR_CLOCK_SKEW_SECS)
        || own_pub_hex == sender_hex
    {
        return Some(DecryptedPushDm {
            recipient_pubkey_hex: own_pub_hex,
            sender_pubkey_hex: sender_hex,
            rumor_id: Some(computed_rumor_id),
            embedded_message_id: None,
            created_at: Some(rumor_event.created_at),
            full_content: None,
            preview_text: None,
            is_silent_control: true,
            is_bitchat_embedded: false,
            is_legacy_v2: outer_is_legacy,
            is_group_message: false,
        });
    }

    if rumor_event.content.starts_with("bitchat1:") {
        let classified = classify_embedded_bitchat_for_push(&rumor_event.content);
        return Some(DecryptedPushDm {
            recipient_pubkey_hex: own_pub_hex,
            sender_pubkey_hex: sender_hex,
            rumor_id: Some(computed_rumor_id),
            embedded_message_id: classified.embedded_message_id,
            created_at: Some(rumor_event.created_at),
            full_content: classified.full_content,
            preview_text: classified.preview_text,
            is_silent_control: classified.is_silent_control,
            is_bitchat_embedded: true,
            is_legacy_v2: outer_is_legacy,
            is_group_message: classified.is_group_message,
        });
    }

    if rumor_event.content.len() > PUSH_MAX_PLAINTEXT_BYTES {
        let truncated: String = rumor_event.content.chars().take(2048).collect();
        let preview = sanitize_push_preview(&truncated);
        return Some(DecryptedPushDm {
            recipient_pubkey_hex: own_pub_hex,
            sender_pubkey_hex: sender_hex,
            rumor_id: Some(computed_rumor_id),
            embedded_message_id: None,
            created_at: Some(rumor_event.created_at),
            full_content: None,
            preview_text: (!preview.is_empty()).then_some(preview),
            is_silent_control: false,
            is_bitchat_embedded: false,
            is_legacy_v2: outer_is_legacy,
            is_group_message: false,
        });
    }

    let trimmed = rumor_event.content.trim();
    if trimmed.is_empty() || trimmed.starts_with("verify:") {
        return Some(DecryptedPushDm {
            recipient_pubkey_hex: own_pub_hex,
            sender_pubkey_hex: sender_hex,
            rumor_id: Some(computed_rumor_id),
            embedded_message_id: None,
            created_at: Some(rumor_event.created_at),
            full_content: None,
            preview_text: None,
            is_silent_control: true,
            is_bitchat_embedded: false,
            is_legacy_v2: outer_is_legacy,
            is_group_message: false,
        });
    }

    let preview = sanitize_push_preview(trimmed);
    Some(DecryptedPushDm {
        recipient_pubkey_hex: own_pub_hex,
        sender_pubkey_hex: sender_hex,
        rumor_id: Some(computed_rumor_id),
        embedded_message_id: None,
        created_at: Some(rumor_event.created_at),
        full_content: Some(rumor_event.content),
        preview_text: Some(preview),
        is_silent_control: false,
        is_bitchat_embedded: false,
        is_legacy_v2: outer_is_legacy,
        is_group_message: false,
    })
}

fn decrypt_nip17_layer(
    ciphertext: &str,
    recipient_priv: &[u8; 32],
    sender_pub: &[u8; 32],
) -> Option<String> {
    if ciphertext.starts_with(LEGACY_V2_PREFIX) {
        decrypt_legacy_v2_with_limit(
            ciphertext,
            recipient_priv,
            sender_pub,
            PUSH_MAX_CIPHERTEXT_BYTES,
        )
        .ok()
    } else {
        let conv = nip44::conversation_key(recipient_priv, sender_pub).ok()?;
        nip44::decrypt(ciphertext, &conv).ok()
    }
}

fn valid_push_rumor_tags(
    tags: &[Vec<String>],
    is_legacy: bool,
    recipient_pubkey_hex: &str,
    sender_pubkey_hex: &str,
) -> bool {
    if tags.is_empty() {
        return true;
    }
    if is_legacy {
        return tags.len() == 1
            && tags[0].len() == 2
            && tags[0][0] == "p"
            && tags[0][1] == recipient_pubkey_hex;
    }
    let p_tags: Vec<&Vec<String>> = tags
        .iter()
        .filter(|t| t.first().map(String::as_str) == Some("p"))
        .collect();
    if p_tags.is_empty() {
        return false;
    }
    let addresses_recipient = p_tags
        .iter()
        .any(|t| t.len() >= 2 && t[1].eq_ignore_ascii_case(recipient_pubkey_hex));
    let is_self_copy = sender_pubkey_hex == recipient_pubkey_hex
        && p_tags.iter().any(|t| t.len() >= 2 && t[1].len() == 64);
    addresses_recipient || is_self_copy
}

struct ClassifiedEmbedded {
    full_content: Option<String>,
    preview_text: Option<String>,
    embedded_message_id: Option<String>,
    is_group_message: bool,
    is_silent_control: bool,
}

fn classify_embedded_bitchat_for_push(raw: &str) -> ClassifiedEmbedded {
    let silent = || ClassifiedEmbedded {
        full_content: None,
        preview_text: None,
        embedded_message_id: None,
        is_group_message: false,
        is_silent_control: true,
    };

    let Ok(packet) = decode_embedded_bitchat(raw) else {
        return silent();
    };
    let Some(msg_type) = MessageType::from_u8(packet.packet_type) else {
        return silent();
    };

    if msg_type == MessageType::GroupMessage {
        if is_silent_group_telemetry_envelope(&packet.payload) {
            return ClassifiedEmbedded {
                full_content: None,
                preview_text: None,
                embedded_message_id: None,
                is_group_message: true,
                is_silent_control: true,
            };
        }
        return ClassifiedEmbedded {
            full_content: None,
            preview_text: Some("New group message".to_string()),
            embedded_message_id: None,
            is_group_message: true,
            is_silent_control: false,
        };
    }

    if msg_type != MessageType::NoiseEncrypted || packet.payload.is_empty() {
        return silent();
    }

    let noise_type = packet.payload[0];
    let body = &packet.payload[1..];
    match NoisePayloadType::from_u8(noise_type) {
        Some(NoisePayloadType::PrivateMessage) => {
            if let Ok(pm) = PrivateMessagePacket::decode(body) {
                let trimmed = pm.content.trim();
                if trimmed.is_empty()
                    || is_favorite_control_content(trimmed)
                    || trimmed.starts_with("verify:")
                {
                    return ClassifiedEmbedded {
                        full_content: None,
                        preview_text: None,
                        embedded_message_id: Some(pm.message_id),
                        is_group_message: false,
                        is_silent_control: true,
                    };
                }
                let preview = sanitize_push_preview(trimmed);
                let full = (pm.content.len() <= PUSH_MAX_PLAINTEXT_BYTES).then_some(pm.content);
                ClassifiedEmbedded {
                    full_content: full,
                    preview_text: Some(preview),
                    embedded_message_id: Some(pm.message_id),
                    is_group_message: false,
                    is_silent_control: false,
                }
            } else {
                ClassifiedEmbedded {
                    full_content: None,
                    preview_text: None,
                    embedded_message_id: None,
                    is_group_message: false,
                    is_silent_control: false,
                }
            }
        }
        Some(NoisePayloadType::GroupInvite) => ClassifiedEmbedded {
            full_content: None,
            preview_text: Some("Group invitation".to_string()),
            embedded_message_id: None,
            is_group_message: true,
            is_silent_control: false,
        },
        Some(NoisePayloadType::PrivateFile) => ClassifiedEmbedded {
            full_content: None,
            preview_text: Some("New media message".to_string()),
            embedded_message_id: None,
            is_group_message: false,
            is_silent_control: false,
        },
        _ => silent(),
    }
}

/// Checks if a group message envelope's clear outer header carries the silent-telemetry flag
/// (`GroupMessageEnvelope` wire layout: `version(1) | group_id(16) | epoch(4) | ...`, bit 0 of
/// optional flags / or `bitchat_wire::GroupMessageEnvelope::decode` check).
fn is_silent_group_telemetry_envelope(payload: &[u8]) -> bool {
    bitchat_wire::GroupMessageEnvelope::decode(payload).is_some_and(|env| env.is_silent_telemetry)
}

// ---------------------------------------------------------------------------
// Lock-Screen Preview Sanitization & Cashu Bearer-Token Detection
// ---------------------------------------------------------------------------

/// Sanitizes message content for lock-screen notification previews so encrypted remote media
/// descriptors (`[bitchat-media:...]`), media prefixes, and Cashu bearer ecash tokens
/// (`cashuA`/`cashuB`) are never rendered verbatim.
pub fn sanitize_push_preview(raw: &str) -> String {
    let mut text = raw.trim();
    // Strip leading `[reply:<id>|<sender>|<snippet>]\n...` header
    if text.starts_with("[reply:") {
        if let Some(nl_idx) = text.find(['\n', '\r']) {
            let header_line = text[..nl_idx].trim_end_matches([' ', '\t']);
            if header_line.ends_with(']') {
                let after = text[nl_idx + 1..].trim();
                if !after.is_empty() {
                    text = after;
                }
            }
        } else if let Some(close_idx) = text.rfind(']') {
            let after = text[close_idx + 1..].trim();
            if !after.is_empty() {
                text = after;
            }
        }
    }
    // Strip BitChat wire quoted-reply prefix (`> @sender: snippet\nbody`)
    if text.starts_with("> @") {
        if let Some(nl_idx) = text.find('\n') {
            let after = text[nl_idx + 1..].trim();
            if !after.is_empty() {
                text = after;
            }
        }
    }

    if text.contains("[bitchat-media:") {
        return "Encrypted media".to_string();
    }
    if text.starts_with("[voice]") {
        return "Voice message".to_string();
    }
    if text.starts_with("[image]") {
        return "Photo".to_string();
    }
    if text.starts_with("[file]") {
        return "File".to_string();
    }
    if contains_cashu_bearer_token(text) {
        return "Cashu ecash".to_string();
    }

    let collapsed = text.replace("\r\n", " ").replace(['\n', '\r'], " ");
    let collapsed = collapsed.trim();
    let mut chars = collapsed.chars();
    let prefix: String = chars.by_ref().take(PUSH_PREVIEW_MAX_CHARS).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

/// Fast UTF-8 prefilter checking for `cashuA`, `cashuB`, `cashu:` (case-insensitive), or `%63`/`%43`.
pub fn might_contain_cashu_bearer_token(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() < 12 {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        let b0 = b[i];
        if b0 == b'%'
            && i + 2 < b.len()
            && (b[i + 1] == b'6' || b[i + 1] == b'4')
            && b[i + 2] == b'3'
        {
            return true;
        }
        if i + 5 < b.len()
            && (b0 | 0x20) == b'c'
            && (b[i + 1] | 0x20) == b'a'
            && (b[i + 2] | 0x20) == b's'
            && (b[i + 3] | 0x20) == b'h'
            && (b[i + 4] | 0x20) == b'u'
        {
            let next = b[i + 5];
            let exact_v3_v4 = b0 == b'c'
                && b[i + 1] == b'a'
                && b[i + 2] == b's'
                && b[i + 3] == b'h'
                && b[i + 4] == b'u'
                && (next == b'A' || next == b'B');
            if exact_v3_v4 || next == b':' {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Returns `true` iff `text` contains a Cashu V3 (`cashuA`) or V4 (`cashuB`) bearer token,
/// `cashu:`/`cashu://` URI, or HTTP(S) wallet redeem link carrying a token in its query/fragment.
pub fn contains_cashu_bearer_token(text: &str) -> bool {
    if !might_contain_cashu_bearer_token(text) {
        return false;
    }
    for raw_word in text.split_whitespace() {
        let word = trim_wrapper_punctuation(raw_word);
        if word.len() < 12 {
            continue;
        }
        if starts_with_ascii_ci(word, "http://") || starts_with_ascii_ci(word, "https://") {
            let Some(qf_idx) = word.find(['?', '#']) else {
                continue;
            };
            let suffix = &word[qf_idx + 1..];
            for part in suffix.split(['?', '#', '&', '=']) {
                let candidate = decode_percent_if_bounded(trim_wrapper_punctuation(part));
                if has_bare_cashu_token(&candidate) {
                    return true;
                }
            }
            continue;
        }
        if starts_with_ascii_ci(word, "cashu://") {
            let decoded = decode_percent_if_bounded(&word[8..]);
            if starts_with_cashu_payload(trim_wrapper_punctuation(&decoded)) {
                return true;
            }
            continue;
        }
        if starts_with_ascii_ci(word, "cashu:") {
            let decoded = decode_percent_if_bounded(&word[6..]);
            if starts_with_cashu_payload(trim_wrapper_punctuation(&decoded)) {
                return true;
            }
            continue;
        }
        if has_bare_cashu_token(word) {
            return true;
        }
    }
    false
}

fn is_leading_token_punct(c: char) -> bool {
    matches!(
        c,
        '"' | '\''
            | '('
            | '['
            | '{'
            | '<'
            | '>'
            | '*'
            | '_'
            | '~'
            | '`'
            | '“'
            | '‘'
            | '«'
            | '—'
            | '–'
    )
}

fn is_trailing_token_punct(c: char) -> bool {
    matches!(
        c,
        '"' | '\''
            | '.'
            | ','
            | ';'
            | ':'
            | '!'
            | '?'
            | ')'
            | ']'
            | '}'
            | '>'
            | '*'
            | '~'
            | '`'
            | '”'
            | '’'
            | '»'
    )
}

fn trim_wrapper_punctuation(s: &str) -> &str {
    s.trim_start_matches(is_leading_token_punct)
        .trim_end_matches(is_trailing_token_punct)
}

fn starts_with_ascii_ci(s: &str, lower_prefix: &str) -> bool {
    let sb = s.as_bytes();
    let pb = lower_prefix.as_bytes();
    if sb.len() < pb.len() {
        return false;
    }
    sb[..pb.len()].eq_ignore_ascii_case(pb)
}

fn decode_percent_if_bounded(s: &str) -> String {
    if s.len() > PUSH_MAX_CASHU_PERCENT_DECODE_BYTES || !s.as_bytes().contains(&b'%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn has_bare_cashu_token(s: &str) -> bool {
    for prefix in ["cashuA", "cashuB"] {
        let mut search_from = 0;
        while let Some(rel) = s[search_from..].find(prefix) {
            let idx = search_from + rel;
            let at_valid_boundary = if idx == 0 {
                true
            } else {
                let prev = s[..idx].chars().next_back().unwrap_or('a');
                prev == '`'
                    || prev == '='
                    || (!prev.is_alphanumeric() && !matches!(prev, '/' | '\\' | '_' | '.' | '-'))
            };
            if at_valid_boundary && starts_with_cashu_payload(&s[idx..]) {
                return true;
            }
            search_from = idx + prefix.len();
        }
    }
    false
}

fn starts_with_cashu_payload(s: &str) -> bool {
    let is_v3 = if s.starts_with("cashuA") {
        true
    } else if s.starts_with("cashuB") {
        false
    } else {
        return false;
    };
    let body = &s[6..];
    let allow_slash = is_v3 && (body.starts_with("ey") || body.starts_with("ew"));
    let mut valid_count = 0usize;
    for b in body.bytes() {
        let ok = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'+' | b'=' | b'.')
            || (allow_slash && b == b'/');
        if !ok {
            break;
        }
        valid_count += 1;
        if valid_count >= 12 {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Sealed Extension Metadata (`BCM1`) & Handoff Key Derivation
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct SealedExtensionMetadata {
    pub peer_names: BTreeMap<String, String>,
    pub peer_ids: BTreeMap<String, String>,
    pub blocked_pubkeys: Vec<String>,
    pub muted_pubkeys: Vec<String>,
    pub ephemeral_pubkeys: Vec<String>,
}

impl SealedExtensionMetadata {
    pub fn from_json_value(v: &serde_json::Value) -> Option<Self> {
        let obj = v.as_object()?;
        let map_field = |k: &str| -> BTreeMap<String, String> {
            let mut out = BTreeMap::new();
            if let Some(m) = obj.get(k).and_then(|x| x.as_object()) {
                for (mk, mv) in m {
                    if let Some(s) = mv.as_str() {
                        out.insert(mk.clone(), s.to_owned());
                    }
                }
            }
            out
        };
        let list_field = |k: &str| -> Vec<String> {
            obj.get(k)
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        Some(Self {
            peer_names: map_field("peer_names"),
            peer_ids: map_field("peer_ids"),
            blocked_pubkeys: list_field("blocked_pubkeys"),
            muted_pubkeys: list_field("muted_pubkeys"),
            ephemeral_pubkeys: list_field("ephemeral_pubkeys"),
        })
    }
}

/// Derives the 32-byte ChaCha20-Poly1305 sealing key for extension contact/blocklist metadata.
pub fn derive_push_metadata_sealing_key(nostr_privkey: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(b"bitchat-push-metadata-v1"), nostr_privkey);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(b"contact-blocklist-metadata", &mut *key)
        .expect("32-byte HKDF-SHA256 output is always valid");
    key
}

/// Derives the 32-byte ChaCha20-Poly1305 sealing key for extension pending handoffs.
pub fn derive_push_handoff_sealing_key(nostr_privkey: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(b"bitchat-push-handoff-v1"), nostr_privkey);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(b"pending-handoffs", &mut *key)
        .expect("32-byte HKDF-SHA256 output is always valid");
    key
}

/// Encodes `SealedExtensionMetadata` in compact binary `BCM1` wire format.
pub fn encode_push_binary_metadata(meta: &SealedExtensionMetadata) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&PUSH_BINARY_METADATA_MAGIC);
    append_map(&mut out, &meta.peer_names);
    append_map(&mut out, &meta.peer_ids);
    append_list(&mut out, &meta.blocked_pubkeys);
    append_list(&mut out, &meta.muted_pubkeys);
    append_list(&mut out, &meta.ephemeral_pubkeys);
    out
}

/// Decodes `BCM1` binary metadata.
pub fn decode_push_binary_metadata(data: &[u8]) -> Option<SealedExtensionMetadata> {
    if data.len() < 24 || data[..4] != PUSH_BINARY_METADATA_MAGIC {
        return None;
    }
    let mut offset = 4usize;
    let peer_names = read_map(data, &mut offset)?;
    let peer_ids = read_map(data, &mut offset)?;
    let blocked_pubkeys = read_list(data, &mut offset)?;
    let muted_pubkeys = read_list(data, &mut offset)?;
    let ephemeral_pubkeys = read_list(data, &mut offset)?;
    if offset != data.len() {
        return None;
    }
    Some(SealedExtensionMetadata {
        peer_names,
        peer_ids,
        blocked_pubkeys,
        muted_pubkeys,
        ephemeral_pubkeys,
    })
}

/// Seals `SealedExtensionMetadata` as `nonce(12) || ciphertext || tag(16)`.
pub fn seal_push_metadata(
    meta: &SealedExtensionMetadata,
    nostr_privkey: &[u8; 32],
    nonce: [u8; 12],
) -> Option<Vec<u8>> {
    let key = derive_push_metadata_sealing_key(nostr_privkey);
    let plain = Zeroizing::new(encode_push_binary_metadata(meta));
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), plain.as_slice())
        .ok()?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Some(out)
}

/// Opens sealed `BCM1` extension metadata.
pub fn open_push_metadata(
    combined: &[u8],
    nostr_privkey: &[u8; 32],
) -> Option<SealedExtensionMetadata> {
    if combined.len() < 12 + 16 {
        return None;
    }
    let key = derive_push_metadata_sealing_key(nostr_privkey);
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&combined[..12]), &combined[12..])
            .ok()?,
    );
    decode_push_binary_metadata(&plain)
}

fn append_u32(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&(v as u32).to_be_bytes());
}

fn append_str(out: &mut Vec<u8>, s: &str) {
    append_u32(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

fn append_map(out: &mut Vec<u8>, map: &BTreeMap<String, String>) {
    append_u32(out, map.len());
    for (k, v) in map {
        append_str(out, k);
        append_str(out, v);
    }
}

fn append_list(out: &mut Vec<u8>, list: &[String]) {
    append_u32(out, list.len());
    for item in list {
        append_str(out, item);
    }
}

fn read_u32(data: &[u8], offset: &mut usize) -> Option<usize> {
    let end = offset.checked_add(4)?;
    if end > data.len() {
        return None;
    }
    let v = u32::from_be_bytes([
        data[*offset],
        data[*offset + 1],
        data[*offset + 2],
        data[*offset + 3],
    ]);
    *offset = end;
    usize::try_from(v).ok()
}

fn read_str(data: &[u8], offset: &mut usize) -> Option<String> {
    let len = read_u32(data, offset)?;
    let end = offset.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let s = std::str::from_utf8(&data[*offset..end]).ok()?.to_string();
    *offset = end;
    Some(s)
}

fn read_map(data: &[u8], offset: &mut usize) -> Option<BTreeMap<String, String>> {
    let count = read_u32(data, offset)?;
    if count > PUSH_METADATA_MAX_ITEMS {
        return None;
    }
    let mut map = BTreeMap::new();
    for _ in 0..count {
        let k = read_str(data, offset)?;
        let v = read_str(data, offset)?;
        map.insert(k, v);
    }
    Some(map)
}

fn read_list(data: &[u8], offset: &mut usize) -> Option<Vec<String>> {
    let count = read_u32(data, offset)?;
    if count > PUSH_METADATA_MAX_ITEMS {
        return None;
    }
    let mut list = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        list.push(read_str(data, offset)?);
    }
    Some(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_keypair;
    use crate::protocol::{create_private_message, EnvelopeFormat};

    #[test]
    fn blinded_wake_tag_rotates_daily_and_is_deterministic() {
        let key = [0x42u8; 32];
        let day0_a = blinded_wake_tag(&key, 86_400 * 20_000);
        let day0_b = blinded_wake_tag(&key, 86_400 * 20_000 + 86_399);
        let day1 = blinded_wake_tag(&key, 86_400 * 20_001);
        assert_eq!(day0_a.len(), 64);
        assert_eq!(day0_a, day0_b);
        assert_ne!(day0_a, day1);
    }

    #[test]
    fn nip98_auth_and_fail_closed_panic_revocation() {
        let kp = generate_keypair().unwrap();
        let req = build_push_register_request(
            "https://push.bitchat.chat/",
            false,
            "iOS",
            "deadbeef01",
            "chat.bitchat",
            false,
            false,
            &kp.private_key_hex,
            1_750_000_000,
        )
        .unwrap();
        assert_eq!(req.url, "https://push.bitchat.chat/v1/register");
        assert!(req.authorization_header.starts_with("Nostr "));

        // Decode NIP-98 event and verify signature + tags
        let raw_b64 = req.authorization_header.strip_prefix("Nostr ").unwrap();
        let decoded = STANDARD.decode(raw_b64).unwrap();
        let ev: NostrEvent = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(ev.kind, EventKind::HttpAuth.as_u32());
        assert!(ev.verify_signature());
        assert!(ev.tags.iter().any(|t| t[0] == "payload"));

        // Clearnet panic revocation MUST fail closed!
        assert!(prepare_panic_revocation(
            "https://push.bitchat.chat",
            false,
            "deadbeef01",
            &kp.private_key_hex,
            1_750_000_000,
        )
        .is_none());

        // Tor-enabled .onion panic revocation succeeds
        let plan = prepare_panic_revocation(
            "https://exampleonionhost1234.onion",
            true,
            "deadbeef01",
            &kp.private_key_hex,
            1_750_000_000,
        )
        .unwrap();
        assert!(plan.tor_enabled);
        assert_eq!(
            plan.request.url,
            "https://exampleonionhost1234.onion/v1/unregister"
        );
    }

    #[test]
    fn preview_sanitization_redacts_cashu_media_and_reply_headers() {
        assert_eq!(
            sanitize_push_preview("[reply:123|Alice|hi [there]]\nActual message"),
            "Actual message"
        );
        assert_eq!(sanitize_push_preview("> @Alice: prev\nHello"), "Hello");
        assert_eq!(
            sanitize_push_preview("[bitchat-media:v1:abc]"),
            "Encrypted media"
        );
        assert_eq!(sanitize_push_preview("[voice]clip.m4a"), "Voice message");
        assert_eq!(sanitize_push_preview("[image]pic.jpg"), "Photo");
        assert_eq!(sanitize_push_preview("[file]doc.pdf"), "File");

        // Bare Cashu tokens + URI + URL query param redacted
        assert_eq!(
            sanitize_push_preview("Here is cashuAeyJ0b2tlbiI6W119"),
            "Cashu ecash"
        );
        assert_eq!(
            sanitize_push_preview("Pay cashuBBo2F0a1h1YWJjZGVmZ2hpamts"),
            "Cashu ecash"
        );
        assert_eq!(
            sanitize_push_preview("https://wallet.example/redeem?token=cashuAeyJ0b2tlbiI6W119"),
            "Cashu ecash"
        );
        // Repo URL path is NOT a bearer token
        assert!(!contains_cashu_bearer_token(
            "https://github.com/cashubtc/nuts/blob/main/00.md"
        ));
        assert!(!contains_cashu_bearer_token(
            "https://github.com/cashuBTC/nuts/blob/main/00.md"
        ));

        // 240-char cap
        let long_msg = "a".repeat(300);
        let preview = sanitize_push_preview(&long_msg);
        assert_eq!(preview.chars().count(), 241);
        assert!(preview.ends_with('…'));
    }

    #[test]
    fn decrypt_push_gift_wrap_and_sealed_bcm1_metadata_roundtrip() {
        let sender = generate_keypair().unwrap();
        let recipient = generate_keypair().unwrap();
        let now = 1_750_000_000i64;
        let gw = create_private_message(
            "Hello secret push!",
            &recipient.public_key_hex,
            &sender.private_key_hex,
            EnvelopeFormat::Nip44V2,
            now,
        )
        .unwrap();

        let decrypted = decrypt_and_classify_push_gift_wrap(
            &gw.pubkey,
            &gw.content,
            &recipient.private_key_hex,
            now + 5,
        )
        .unwrap();
        assert_eq!(decrypted.sender_pubkey_hex, sender.public_key_hex);
        assert_eq!(
            decrypted.preview_text.as_deref(),
            Some("Hello secret push!")
        );
        assert!(!decrypted.is_silent_control);

        // Sealed BCM1 metadata roundtrip
        let mut meta = SealedExtensionMetadata::default();
        meta.peer_names.insert("aa".repeat(32), "Alice".into());
        meta.blocked_pubkeys.push("bb".repeat(32));
        let priv_bytes =
            decode_hex_32(&recipient.private_key_hex, NostrError::InvalidPrivateKey).unwrap();
        let sealed = seal_push_metadata(&meta, &priv_bytes, [7u8; 12]).unwrap();
        assert_eq!(open_push_metadata(&sealed, &priv_bytes).unwrap(), meta);
    }
}
