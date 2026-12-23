use zeroize::Zeroize;

use crate::error::NostrError;
use crate::event::{EventKind, NostrEvent};
use crate::keys::{decode_hex_32, derive_xonly_public_key_hex, generate_keypair, random_bytes};
use crate::legacy_v2::{
    decrypt_legacy_v2, encrypt_legacy_v2, LEGACY_V2_PREFIX, MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
};
use crate::nip44;
use crate::relays::normalize_relay_url;

/// Outbound NIP-17 / NIP-59 backdating ceiling: 48 hours (172,800 s, standard NIP-59
/// and aligned with `bitchat-ios` `TransportConfig.nostrNIP59MaxBackdateSeconds`).
pub const NIP17_DEFAULT_MAX_PAST_SECONDS: i64 = 172_800;

/// Legacy `v2:` seal & gift-wrap timestamp jitter (±15 minutes).
pub const LEGACY_V2_JITTER_SECONDS: i64 = 900;

/// Wire encryption format for kind-1059 / kind-13 private envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeFormat {
    /// Historical BitChat `v2:` XChaCha20-Poly1305 format (backward compatible with all released clients).
    LegacyV2,
    /// Standard NIP-17 / NIP-44 v2 / NIP-59 format (interoperable with Damus, Amethyst, Primal, etc.).
    Nip44V2,
}

/// Authenticated result of decrypting a kind-1059 private message envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedPrivateMessage {
    pub content: String,
    pub sender_pubkey: String,
    pub timestamp: i64,
    pub format: EnvelopeFormat,
    pub rumor_id: String,
    pub rumor_tags: Vec<Vec<String>>,
}

impl DecryptedPrivateMessage {
    /// For NIP-17 multi-device self-copies (`sender_pubkey == local_pubkey`), returns
    /// the first `p` tag naming a remote peer pubkey.
    pub fn first_peer_recipient_pubkey(&self, local_pubkey: &str) -> Option<String> {
        let local = local_pubkey.to_ascii_lowercase();
        for tag in &self.rumor_tags {
            if tag.len() >= 2 && tag[0] == "p" {
                let candidate = tag[1].to_ascii_lowercase();
                if candidate.len() == 64 && candidate != local {
                    return Some(candidate);
                }
            }
        }
        None
    }

    /// Original BitChat message ID carried on linked-device NIP-17 self-copies (`bitchat-mid` tag).
    pub fn original_message_id(&self) -> Option<String> {
        for tag in &self.rumor_tags {
            if tag.len() >= 2 && tag[0] == "bitchat-mid" {
                let trimmed = tag[1].trim();
                if !trimmed.is_empty() && trimmed.len() <= 128 {
                    return Some(trimmed.to_string());
                }
            }
        }
        None
    }
}

/// Create a private DM gift-wrap (kind 1059) using either `EnvelopeFormat::Nip44V2`
/// or `EnvelopeFormat::LegacyV2` at `now_unix_secs`.
pub fn create_private_message(
    content: &str,
    recipient_pubkey_hex: &str,
    sender_private_key_hex: &str,
    format: EnvelopeFormat,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    create_private_message_with_options(
        content,
        recipient_pubkey_hex,
        sender_private_key_hex,
        format,
        &[],
        None,
        now_unix_secs,
        now_unix_secs,
    )
}

/// Create a NIP-17 self-copy addressed to the sender's own pubkey so linked devices stay in sync.
pub fn create_nip17_self_copy(
    content: &str,
    peer_recipient_pubkey_hex: &str,
    sender_private_key_hex: &str,
    original_message_id: Option<&str>,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let sender_pubkey_hex = derive_xonly_public_key_hex(sender_private_key_hex)?;
    let mut extra_tags = Vec::new();
    if let Some(mid) = original_message_id {
        if !mid.is_empty() {
            extra_tags.push(vec!["bitchat-mid".to_string(), mid.to_string()]);
        }
    }
    create_private_message_with_options(
        content,
        peer_recipient_pubkey_hex,
        sender_private_key_hex,
        EnvelopeFormat::Nip44V2,
        &extra_tags,
        Some(&sender_pubkey_hex),
        now_unix_secs,
        now_unix_secs,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn create_private_message_with_options(
    content: &str,
    recipient_pubkey_hex: &str,
    sender_private_key_hex: &str,
    format: EnvelopeFormat,
    extra_rumor_tags: &[Vec<String>],
    wrap_recipient_pubkey_hex: Option<&str>,
    rumor_created_at: i64,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let mut sender_priv = decode_hex_32(sender_private_key_hex, NostrError::InvalidPrivateKey)?;
    let sender_pubkey = derive_xonly_public_key_hex(sender_private_key_hex)?;

    let recipient_norm = recipient_pubkey_hex.to_ascii_lowercase();
    let wrap_target_norm = wrap_recipient_pubkey_hex
        .unwrap_or(recipient_pubkey_hex)
        .to_ascii_lowercase();
    let _ = decode_hex_32(&recipient_norm, NostrError::InvalidPublicKey)?;
    let wrap_target_bytes = decode_hex_32(&wrap_target_norm, NostrError::InvalidPublicKey)?;

    let mut rumor_tags: Vec<Vec<String>> = match format {
        EnvelopeFormat::LegacyV2 => Vec::new(),
        EnvelopeFormat::Nip44V2 => vec![vec!["p".to_string(), recipient_norm]],
    };
    rumor_tags.extend_from_slice(extra_rumor_tags);

    let rumor = NostrEvent::new(
        &sender_pubkey,
        rumor_created_at,
        EventKind::DirectMessage.as_u32(),
        rumor_tags,
        content,
    )
    .with_computed_event_id()?;

    let rumor_json = rumor.to_json()?;
    let (seal_content, seal_created_at) = match format {
        EnvelopeFormat::LegacyV2 => (
            encrypt_legacy_v2(&rumor_json, &sender_priv, &wrap_target_bytes)?,
            randomize_legacy_timestamp(now_unix_secs)?,
        ),
        EnvelopeFormat::Nip44V2 => {
            let mut conv_key = nip44::conversation_key(&sender_priv, &wrap_target_bytes)?;
            let enc = nip44::encrypt(&rumor_json, &conv_key);
            conv_key.zeroize();
            (
                enc?,
                randomize_nip59_timestamp(now_unix_secs, NIP17_DEFAULT_MAX_PAST_SECONDS)?,
            )
        }
    };

    let seal = NostrEvent::new(
        &sender_pubkey,
        seal_created_at,
        EventKind::Seal.as_u32(),
        Vec::new(),
        seal_content,
    )
    .sign(&sender_priv);
    sender_priv.zeroize();
    let seal = seal?;

    let seal_json = seal.to_json()?;
    let wrap_kp = generate_keypair()?;
    let mut wrap_priv = decode_hex_32(&wrap_kp.private_key_hex, NostrError::InvalidPrivateKey)?;

    let (wrap_content, wrap_created_at) = match format {
        EnvelopeFormat::LegacyV2 => (
            encrypt_legacy_v2(&seal_json, &wrap_priv, &wrap_target_bytes)?,
            randomize_legacy_timestamp(now_unix_secs)?,
        ),
        EnvelopeFormat::Nip44V2 => {
            let mut conv_key = nip44::conversation_key(&wrap_priv, &wrap_target_bytes)?;
            let enc = nip44::encrypt(&seal_json, &conv_key);
            conv_key.zeroize();
            (
                enc?,
                randomize_nip59_timestamp(now_unix_secs, NIP17_DEFAULT_MAX_PAST_SECONDS)?,
            )
        }
    };

    let res = NostrEvent::new(
        wrap_kp.public_key_hex.clone(),
        wrap_created_at,
        EventKind::GiftWrap.as_u32(),
        vec![vec!["p".to_string(), wrap_target_norm]],
        wrap_content,
    )
    .sign(&wrap_priv);
    wrap_priv.zeroize();
    res
}

/// Check whether `gift_wrap`'s outer tags address `recipient_pubkey_hex` and no other key.
pub fn is_gift_wrap_addressed_to(gift_wrap: &NostrEvent, recipient_pubkey_hex: &str) -> bool {
    let target = recipient_pubkey_hex.to_ascii_lowercase();
    if target.len() != 64 || !target.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    if gift_wrap.content.starts_with(LEGACY_V2_PREFIX) {
        gift_wrap.tags.len() == 1
            && gift_wrap.tags[0].len() == 2
            && gift_wrap.tags[0][0] == "p"
            && gift_wrap.tags[0][1].eq_ignore_ascii_case(&target)
    } else {
        let p_tags: Vec<&Vec<String>> = gift_wrap
            .tags
            .iter()
            .filter(|t| t.first().is_some_and(|k| k == "p"))
            .collect();
        !p_tags.is_empty()
            && p_tags
                .iter()
                .all(|t| t.len() >= 2 && t[1].eq_ignore_ascii_case(&target))
    }
}

/// Strictly authenticate and decrypt an inbound kind-1059 gift-wrap (supporting both
/// legacy BitChat `v2:` and standard NIP-17 / NIP-44 v2 envelopes).
pub fn decrypt_private_message(
    gift_wrap: &NostrEvent,
    recipient_private_key_hex: &str,
) -> Result<DecryptedPrivateMessage, NostrError> {
    let mut recipient_priv =
        decode_hex_32(recipient_private_key_hex, NostrError::InvalidPrivateKey)?;
    let result =
        decrypt_private_message_inner(gift_wrap, recipient_private_key_hex, &recipient_priv);
    recipient_priv.zeroize();
    result
}

fn decrypt_private_message_inner(
    gift_wrap: &NostrEvent,
    recipient_private_key_hex: &str,
    recipient_priv: &[u8; 32],
) -> Result<DecryptedPrivateMessage, NostrError> {
    let recipient_pub = derive_xonly_public_key_hex(recipient_private_key_hex)?;

    // 0. Validate outer gift-wrap before decrypting
    if gift_wrap.content.len() > MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES {
        return Err(NostrError::InvalidCiphertext);
    }
    if gift_wrap.kind != EventKind::GiftWrap.as_u32() {
        return Err(NostrError::InvalidEvent("outer event is not kind 1059"));
    }
    if !is_gift_wrap_addressed_to(gift_wrap, &recipient_pub) {
        return Err(NostrError::InvalidEvent(
            "gift wrap is not addressed to recipient",
        ));
    }
    if !gift_wrap.verify_signature() {
        return Err(NostrError::InvalidSignature);
    }

    let outer_format = detect_format(&gift_wrap.content)?;

    // 1. Unwrap gift wrap -> seal JSON
    let wrap_pub_bytes = decode_hex_32(&gift_wrap.pubkey, NostrError::InvalidPublicKey)?;
    let seal_json = decrypt_layer(
        &gift_wrap.content,
        recipient_priv,
        &wrap_pub_bytes,
        outer_format,
    )?;
    let seal = decode_inner_event(&seal_json)?;

    // 2. Authenticate seal: must be kind 13, empty tags, valid sender Schnorr signature
    if seal.kind != EventKind::Seal.as_u32() {
        return Err(NostrError::InvalidEvent("inner seal is not kind 13"));
    }
    if !seal.tags.is_empty() {
        return Err(NostrError::InvalidEvent("seal must not carry tags"));
    }
    if !seal.verify_signature() {
        return Err(NostrError::InvalidSignature);
    }

    // 3. Enforce consistent format between outer wrap and inner seal (prevents downgrade/confusion)
    let inner_format = detect_format(&seal.content)?;
    if inner_format != outer_format {
        return Err(NostrError::InvalidCiphertext);
    }

    // 4. Open seal -> unsigned kind-14 rumor
    let seal_pub_bytes = decode_hex_32(&seal.pubkey, NostrError::InvalidPublicKey)?;
    let rumor_json = decrypt_layer(&seal.content, recipient_priv, &seal_pub_bytes, inner_format)?;
    let rumor = decode_inner_event(&rumor_json)?;

    if rumor.kind != EventKind::DirectMessage.as_u32() {
        return Err(NostrError::InvalidEvent("rumor is not kind 14"));
    }
    if rumor.sig.is_some() {
        return Err(NostrError::InvalidEvent("rumor must be unsigned"));
    }
    // Exact lowercase equality (seal.pubkey is already verified lowercase hex) so rumor_id
    // is always computed over the canonical lowercase pubkey and matches iOS dedup.
    if seal.pubkey != rumor.pubkey {
        return Err(NostrError::InvalidEvent(
            "seal signer does not match rumor pubkey",
        ));
    }

    let tags_ok = match inner_format {
        EnvelopeFormat::LegacyV2 => {
            rumor.tags.is_empty()
                || (rumor.tags.len() == 1
                    && rumor.tags[0].len() == 2
                    && rumor.tags[0][0] == "p"
                    && rumor.tags[0][1] == recipient_pub)
        }
        EnvelopeFormat::Nip44V2 => {
            valid_nip17_inner_tags(&rumor.tags, &recipient_pub, &seal.pubkey)
        }
    };
    if !tags_ok {
        return Err(NostrError::InvalidEvent("invalid inner rumor tags"));
    }

    Ok(DecryptedPrivateMessage {
        content: rumor.content,
        sender_pubkey: seal.pubkey,
        timestamp: rumor.created_at,
        format: inner_format,
        rumor_id: rumor.id,
        rumor_tags: rumor.tags,
    })
}

fn detect_format(ciphertext: &str) -> Result<EnvelopeFormat, NostrError> {
    if ciphertext.starts_with(LEGACY_V2_PREFIX) {
        Ok(EnvelopeFormat::LegacyV2)
    } else if nip44::is_likely_nip44_v2_payload(ciphertext) {
        Ok(EnvelopeFormat::Nip44V2)
    } else {
        Err(NostrError::InvalidCiphertext)
    }
}

fn decrypt_layer(
    ciphertext: &str,
    recipient_priv: &[u8; 32],
    sender_pub: &[u8; 32],
    format: EnvelopeFormat,
) -> Result<String, NostrError> {
    match format {
        EnvelopeFormat::LegacyV2 => decrypt_legacy_v2(ciphertext, recipient_priv, sender_pub),
        EnvelopeFormat::Nip44V2 => {
            let mut conv_key = nip44::conversation_key(recipient_priv, sender_pub)?;
            let res = nip44::decrypt(ciphertext, &conv_key);
            conv_key.zeroize();
            res
        }
    }
}

fn decode_inner_event(json: &str) -> Result<NostrEvent, NostrError> {
    if json.len() > MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES {
        return Err(NostrError::InvalidCiphertext);
    }
    let mut event = NostrEvent::from_json(json)?;
    if event.kind == EventKind::DirectMessage.as_u32() && event.sig.is_none() {
        let canonical = event.with_computed_event_id()?;
        if !event.id.is_empty() && event.id != canonical.id {
            return Err(NostrError::InvalidEvent(
                "rumor id does not match canonical digest",
            ));
        }
        event = canonical;
    }
    Ok(event)
}

fn valid_nip17_inner_tags(tags: &[Vec<String>], recipient_pub: &str, sender_pub: &str) -> bool {
    if tags.is_empty() {
        return true;
    }
    let p_tags: Vec<&Vec<String>> = tags
        .iter()
        .filter(|t| t.first().is_some_and(|k| k == "p"))
        .collect();
    if p_tags.is_empty() {
        return false;
    }
    let addresses_recipient = p_tags
        .iter()
        .any(|t| t.len() >= 2 && t[1].eq_ignore_ascii_case(recipient_pub));
    let is_self_copy = sender_pub.eq_ignore_ascii_case(recipient_pub)
        && p_tags.iter().any(|t| t.len() >= 2 && t[1].len() == 64);
    addresses_recipient || is_self_copy
}

/// Create a signed NIP-17 kind-10050 DM relay list event.
pub fn create_dm_relay_list_event(
    relay_urls: &[String],
    sender_private_key_hex: &str,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let sender_priv = decode_hex_32(sender_private_key_hex, NostrError::InvalidPrivateKey)?;
    let sender_pub = derive_xonly_public_key_hex(sender_private_key_hex)?;

    let mut seen = Vec::new();
    let mut tags = Vec::new();
    for raw in relay_urls {
        if let Some(norm) = normalize_relay_url(raw, None) {
            if norm.starts_with("wss://") && !seen.contains(&norm) {
                seen.push(norm.clone());
                tags.push(vec!["relay".to_string(), norm]);
                if tags.len() >= 8 {
                    break;
                }
            }
        }
    }

    NostrEvent::new(
        sender_pub,
        now_unix_secs,
        EventKind::DmRelayList.as_u32(),
        tags,
        "",
    )
    .sign(&sender_priv)
}

/// Parse validated `wss://` relay URLs from a verified NIP-17 kind-10050 event.
pub fn parse_dm_relay_list(event: &NostrEvent) -> Vec<String> {
    if event.kind != EventKind::DmRelayList.as_u32() || !event.verify_signature() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for tag in &event.tags {
        if tag.len() >= 2 && tag[0] == "relay" {
            if let Some(norm) = normalize_relay_url(&tag[1], None) {
                if norm.starts_with("wss://") && !out.contains(&norm) {
                    out.push(norm);
                    if out.len() >= 8 {
                        break;
                    }
                }
            }
        }
    }
    out
}

/// Create a signed ephemeral geohash public message (kind 20000).
pub fn create_ephemeral_geohash_event(
    content: &str,
    geohash: &str,
    sender_private_key_hex: &str,
    nickname: Option<&str>,
    teleported: bool,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let sender_priv = decode_hex_32(sender_private_key_hex, NostrError::InvalidPrivateKey)?;
    let sender_pub = derive_xonly_public_key_hex(sender_private_key_hex)?;
    let mut tags = vec![vec!["g".to_string(), geohash.to_string()]];
    if let Some(nick) = nickname {
        let trimmed = nick.trim();
        if !trimmed.is_empty() {
            tags.push(vec!["n".to_string(), trimmed.to_string()]);
        }
    }
    if teleported {
        tags.push(vec!["t".to_string(), "teleport".to_string()]);
    }
    NostrEvent::new(
        sender_pub,
        now_unix_secs,
        EventKind::EphemeralEvent.as_u32(),
        tags,
        content,
    )
    .sign(&sender_priv)
}

/// Create a signed geohash presence heartbeat (kind 20001): empty content and no nickname tag.
pub fn create_geohash_presence_event(
    geohash: &str,
    sender_private_key_hex: &str,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let sender_priv = decode_hex_32(sender_private_key_hex, NostrError::InvalidPrivateKey)?;
    let sender_pub = derive_xonly_public_key_hex(sender_private_key_hex)?;
    NostrEvent::new(
        sender_pub,
        now_unix_secs,
        EventKind::GeohashPresence.as_u32(),
        vec![vec!["g".to_string(), geohash.to_string()]],
        "",
    )
    .sign(&sender_priv)
}

fn randomize_nip59_timestamp(now_unix_secs: i64, max_past_secs: i64) -> Result<i64, NostrError> {
    if max_past_secs <= 0 {
        return Ok(now_unix_secs);
    }
    let span = (max_past_secs as u64) + 1;
    let offset = random_u64_below(span)? as i64;
    Ok(now_unix_secs.saturating_sub(offset))
}

fn randomize_legacy_timestamp(now_unix_secs: i64) -> Result<i64, NostrError> {
    let span = (LEGACY_V2_JITTER_SECONDS as u64) * 2 + 1;
    let offset = (random_u64_below(span)? as i64) - LEGACY_V2_JITTER_SECONDS;
    Ok(now_unix_secs.saturating_add(offset))
}

fn random_u64_below(upper_exclusive: u64) -> Result<u64, NostrError> {
    if upper_exclusive <= 1 {
        return Ok(0);
    }
    let mut buf = [0u8; 8];
    let zone = u64::MAX - (u64::MAX % upper_exclusive);
    loop {
        random_bytes(&mut buf)?;
        let val = u64::from_be_bytes(buf);
        if val < zone {
            return Ok(val % upper_exclusive);
        }
    }
}
