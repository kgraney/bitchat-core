use base64::Engine as _;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::error::NostrError;
use crate::event::{EventKind, NostrEvent};
use crate::keys::{decode_hex_32, derive_xonly_public_key_hex, generate_keypair, random_bytes};
use crate::legacy_v2::{
    decrypt_legacy_v2_with_limit, encrypt_legacy_v2_with_limit, LEGACY_V2_PREFIX,
    MAX_LEGACY_V2_CIPHERTEXT_BYTES, MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
};
use crate::nip44;
use crate::place_feed::{
    encode_imeta_tag, is_valid_hex_identifier, normalize_reaction_content,
    PlaceFeedMediaAttachment, PlaceFeedThreadReference, PLACE_FEED_MAX_ATTACHMENTS_PER_NOTE,
};
use crate::pow::{mine_event as pow_mine_event, pow_iteration_budget};
use crate::relays::normalize_relay_url;

/// Outbound NIP-17 / NIP-59 backdating ceiling: 48 hours (172,800 s, standard NIP-59
/// and aligned with `bitchat-ios` `TransportConfig.nostrNIP59MaxBackdateSeconds`).
pub const NIP17_DEFAULT_MAX_PAST_SECONDS: i64 = 172_800;

/// Conservative outbound backdating ceiling (22 hours = 79,200 s) leaving 2 hours of safety
/// slack inside legacy 24-hour lookback subscriptions (matches Android `NostrCrypto`).
pub const ANDROID_NIP17_MAX_PAST_SECONDS: i64 = 79_200;

/// Legacy `v2:` seal & gift-wrap timestamp jitter (±15 minutes).
pub const LEGACY_V2_JITTER_SECONDS: i64 = 900;

/// Outbound seal/gift-wrap timestamp randomization strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampRandomization {
    /// Randomize within `[now - max_past_secs, now]` (never in the future).
    Backdate { max_past_secs: i64 },
    /// Randomize symmetrically within `[now - max_jitter_secs, now + max_jitter_secs]`.
    SymmetricJitter { max_jitter_secs: i64 },
}

/// Configurable options for creating a private DM gift-wrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateMessageOptions {
    pub format: EnvelopeFormat,
    pub extra_rumor_tags: Vec<Vec<String>>,
    pub wrap_recipient_pubkey_hex: Option<String>,
    pub rumor_created_at: i64,
    pub now_unix_secs: i64,
    pub timestamp_randomization: Option<TimestampRandomization>,
    pub include_legacy_recipient_p_tag: bool,
    pub max_legacy_ciphertext_bytes: usize,
}

/// Standard NIP-17 paired outgoing gift-wraps sharing a single canonical kind-14 `rumor_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nip17OutgoingPair {
    pub rumor_id: String,
    pub to_recipient: NostrEvent,
    pub self_copy: NostrEvent,
}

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
                if candidate.len() == 64
                    && candidate.bytes().all(|b| b.is_ascii_hexdigit())
                    && candidate != local
                {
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

    /// Wire-mode hint carried on iOS linked-device NIP-17 self-copies (`bitchat-wire` tag),
    /// e.g. `"bitchatLegacyV2"` or `"bitchatNIP44v2"`, preventing accidental peer-mode downgrade.
    pub fn wire_mode_hint(&self) -> Option<String> {
        for tag in &self.rumor_tags {
            if tag.len() >= 2 && tag[0] == "bitchat-wire" {
                let trimmed = tag[1].trim();
                if !trimmed.is_empty() && trimmed.len() <= 64 {
                    return Some(trimmed.to_string());
                }
            }
        }
        None
    }
}

/// Canonical geohash-scoped DM conversation key matching iOS `GeoDMConversationKey.swift`:
/// `"nostr_" + hex(SHA256("bitchat-geodm-v1|<geohash_lower>|<pubkey_lower>"))[..16]`.
///
/// Prevents a remote pubkey's GeoDMs in different geohashes from colliding with each other or
/// with account-level Nostr DMs (`nostr_<pubkey_prefix_16>`).
pub fn geodm_conversation_key(pubkey_hex: &str, geohash: &str) -> String {
    let seed = format!(
        "bitchat-geodm-v1|{}|{}",
        geohash.trim().to_ascii_lowercase(),
        pubkey_hex.trim().to_ascii_lowercase()
    );
    let digest = Sha256::digest(seed.as_bytes());
    let hex_digest = hex::encode(digest);
    format!("nostr_{}", &hex_digest[..16])
}

/// Canonical deterministic fallback message ID for standard NIP-17 rumors if an external caller
/// ever lacks a 64-hex NIP-01 `rumor_id`: `hex(SHA256("nip17|<sender_lower>|<timestamp>|<content>"))`.
pub fn nip17_fallback_message_id(
    sender_pubkey_hex: &str,
    rumor_timestamp_secs: i64,
    content: &str,
) -> String {
    let seed = format!(
        "nip17|{}|{}|{}",
        sender_pubkey_hex.trim().to_ascii_lowercase(),
        rumor_timestamp_secs,
        content
    );
    hex::encode(Sha256::digest(seed.as_bytes()))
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
    create_nip17_self_copy_with_wire_mode(
        content,
        peer_recipient_pubkey_hex,
        sender_private_key_hex,
        original_message_id,
        None,
        now_unix_secs,
    )
}

/// Create a NIP-17 self-copy optionally attaching `["bitchat-wire", peer_wire_mode]` so linked
/// devices learn the peer's negotiated wire mode without probing.
pub fn create_nip17_self_copy_with_wire_mode(
    content: &str,
    peer_recipient_pubkey_hex: &str,
    sender_private_key_hex: &str,
    original_message_id: Option<&str>,
    peer_wire_mode: Option<&str>,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let sender_pubkey_hex = derive_xonly_public_key_hex(sender_private_key_hex)?;
    let mut extra_tags = Vec::new();
    if let Some(mid) = original_message_id {
        if !mid.is_empty() {
            extra_tags.push(vec!["bitchat-mid".to_string(), mid.to_string()]);
        }
    }
    if let Some(mode) = peer_wire_mode {
        if !mode.is_empty() {
            extra_tags.push(vec!["bitchat-wire".to_string(), mode.to_string()]);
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
    create_private_message_configured(
        content,
        recipient_pubkey_hex,
        sender_private_key_hex,
        &PrivateMessageOptions {
            format,
            extra_rumor_tags: extra_rumor_tags.to_vec(),
            wrap_recipient_pubkey_hex: wrap_recipient_pubkey_hex.map(str::to_string),
            rumor_created_at,
            now_unix_secs,
            timestamp_randomization: None,
            include_legacy_recipient_p_tag: false,
            max_legacy_ciphertext_bytes: MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
        },
    )
}

/// Create a private DM gift-wrap with full cross-platform configurability (timestamp lookback
/// strategy, legacy ciphertext ceiling up to `640 KiB`, and optional legacy inner `p` tag).
pub fn create_private_message_configured(
    content: &str,
    recipient_pubkey_hex: &str,
    sender_private_key_hex: &str,
    options: &PrivateMessageOptions,
) -> Result<NostrEvent, NostrError> {
    let mut sender_priv = decode_hex_32(sender_private_key_hex, NostrError::InvalidPrivateKey)?;
    let sender_pubkey = derive_xonly_public_key_hex(sender_private_key_hex)?;

    let recipient_norm = recipient_pubkey_hex.to_ascii_lowercase();
    let wrap_target_norm = options
        .wrap_recipient_pubkey_hex
        .as_deref()
        .unwrap_or(recipient_pubkey_hex)
        .to_ascii_lowercase();
    let _ = decode_hex_32(&recipient_norm, NostrError::InvalidPublicKey)?;
    let wrap_target_bytes = decode_hex_32(&wrap_target_norm, NostrError::InvalidPublicKey)?;

    let mut rumor_tags: Vec<Vec<String>> = match options.format {
        EnvelopeFormat::LegacyV2 => {
            if options.include_legacy_recipient_p_tag {
                vec![vec!["p".to_string(), recipient_norm]]
            } else {
                Vec::new()
            }
        }
        EnvelopeFormat::Nip44V2 => vec![vec!["p".to_string(), recipient_norm]],
    };
    rumor_tags.extend_from_slice(&options.extra_rumor_tags);

    let rumor = NostrEvent::new(
        &sender_pubkey,
        options.rumor_created_at,
        EventKind::DirectMessage.as_u32(),
        rumor_tags,
        content,
    )
    .with_computed_event_id()?;

    let randomization = options
        .timestamp_randomization
        .unwrap_or(match options.format {
            EnvelopeFormat::LegacyV2 => TimestampRandomization::SymmetricJitter {
                max_jitter_secs: LEGACY_V2_JITTER_SECONDS,
            },
            EnvelopeFormat::Nip44V2 => TimestampRandomization::Backdate {
                max_past_secs: NIP17_DEFAULT_MAX_PAST_SECONDS,
            },
        });

    let res = wrap_rumor_for_target(
        &rumor,
        &sender_priv,
        &sender_pubkey,
        &wrap_target_bytes,
        &wrap_target_norm,
        options.format,
        options.now_unix_secs,
        randomization,
        options.max_legacy_ciphertext_bytes,
    );
    sender_priv.zeroize();
    res
}

/// Create a standard NIP-17 DM and a self-copy of the **exact same canonical kind-14 rumor**
/// (identical `rumor_id`), wrapped independently to `recipient_pubkey_hex` and the sender's own
/// pubkey.
#[allow(clippy::too_many_arguments)]
pub fn create_nip17_private_message_with_self_copy(
    content: &str,
    recipient_pubkey_hex: &str,
    sender_private_key_hex: &str,
    extra_rumor_tags: &[Vec<String>],
    rumor_created_at: i64,
    now_unix_secs: i64,
    max_past_secs: i64,
) -> Result<Nip17OutgoingPair, NostrError> {
    let mut sender_priv = decode_hex_32(sender_private_key_hex, NostrError::InvalidPrivateKey)?;
    let sender_pubkey = derive_xonly_public_key_hex(sender_private_key_hex)?;
    let recipient_norm = recipient_pubkey_hex.to_ascii_lowercase();
    let recipient_bytes = decode_hex_32(&recipient_norm, NostrError::InvalidPublicKey)?;
    let sender_pub_bytes = decode_hex_32(&sender_pubkey, NostrError::InvalidPublicKey)?;

    let mut rumor_tags = vec![vec!["p".to_string(), recipient_norm.clone()]];
    rumor_tags.extend_from_slice(extra_rumor_tags);
    let rumor = NostrEvent::new(
        &sender_pubkey,
        rumor_created_at,
        EventKind::DirectMessage.as_u32(),
        rumor_tags,
        content,
    )
    .with_computed_event_id()?;

    let rand_mode = TimestampRandomization::Backdate { max_past_secs };
    let to_recipient = wrap_rumor_for_target(
        &rumor,
        &sender_priv,
        &sender_pubkey,
        &recipient_bytes,
        &recipient_norm,
        EnvelopeFormat::Nip44V2,
        now_unix_secs,
        rand_mode,
        MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
    );
    let self_copy = match to_recipient {
        Ok(ref _rec) => wrap_rumor_for_target(
            &rumor,
            &sender_priv,
            &sender_pubkey,
            &sender_pub_bytes,
            &sender_pubkey,
            EnvelopeFormat::Nip44V2,
            now_unix_secs,
            rand_mode,
            MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
        ),
        Err(e) => {
            sender_priv.zeroize();
            return Err(e);
        }
    };
    sender_priv.zeroize();

    Ok(Nip17OutgoingPair {
        rumor_id: rumor.id,
        to_recipient: to_recipient?,
        self_copy: self_copy?,
    })
}

/// Create a BitChat-embedded (`bitchat1:`) private message in `preferred_format`, automatically
/// falling back to `EnvelopeFormat::LegacyV2` (up to `max_legacy_ciphertext_bytes`, e.g. 640 KiB)
/// if `preferred_format == Nip44V2` exceeds NIP-44 v2's 65,535-byte plaintext ceiling.
#[allow(clippy::too_many_arguments)]
pub fn create_bitchat_private_message(
    content: &str,
    recipient_pubkey_hex: &str,
    sender_private_key_hex: &str,
    preferred_format: EnvelopeFormat,
    rumor_created_at: i64,
    now_unix_secs: i64,
    max_past_secs: i64,
    max_legacy_ciphertext_bytes: usize,
) -> Result<NostrEvent, NostrError> {
    if preferred_format == EnvelopeFormat::Nip44V2 {
        let nip44_opts = PrivateMessageOptions {
            format: EnvelopeFormat::Nip44V2,
            extra_rumor_tags: Vec::new(),
            wrap_recipient_pubkey_hex: None,
            rumor_created_at,
            now_unix_secs,
            timestamp_randomization: Some(TimestampRandomization::Backdate { max_past_secs }),
            include_legacy_recipient_p_tag: false,
            max_legacy_ciphertext_bytes,
        };
        match create_private_message_configured(
            content,
            recipient_pubkey_hex,
            sender_private_key_hex,
            &nip44_opts,
        ) {
            Ok(ev) => return Ok(ev),
            Err(NostrError::InvalidPlaintextLength) => {}
            Err(e) => return Err(e),
        }
    }
    let legacy_opts = PrivateMessageOptions {
        format: EnvelopeFormat::LegacyV2,
        extra_rumor_tags: Vec::new(),
        wrap_recipient_pubkey_hex: None,
        rumor_created_at,
        now_unix_secs,
        timestamp_randomization: Some(TimestampRandomization::Backdate { max_past_secs }),
        include_legacy_recipient_p_tag: true,
        max_legacy_ciphertext_bytes: max_legacy_ciphertext_bytes
            .max(MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES),
    };
    create_private_message_configured(
        content,
        recipient_pubkey_hex,
        sender_private_key_hex,
        &legacy_opts,
    )
}

#[allow(clippy::too_many_arguments)]
fn wrap_rumor_for_target(
    rumor: &NostrEvent,
    sender_priv: &[u8; 32],
    sender_pubkey: &str,
    wrap_target_bytes: &[u8; 32],
    wrap_target_norm: &str,
    format: EnvelopeFormat,
    now_unix_secs: i64,
    randomization: TimestampRandomization,
    max_legacy_ciphertext_bytes: usize,
) -> Result<NostrEvent, NostrError> {
    let rumor_json = rumor.to_json()?;
    let seal_content = match format {
        EnvelopeFormat::LegacyV2 => encrypt_legacy_v2_with_limit(
            &rumor_json,
            sender_priv,
            wrap_target_bytes,
            max_legacy_ciphertext_bytes,
        )?,
        EnvelopeFormat::Nip44V2 => {
            let mut conv_key = nip44::conversation_key(sender_priv, wrap_target_bytes)?;
            let enc = nip44::encrypt(&rumor_json, &conv_key);
            conv_key.zeroize();
            enc?
        }
    };
    let seal_created_at = apply_timestamp_randomization(now_unix_secs, randomization)?;

    let seal = NostrEvent::new(
        sender_pubkey,
        seal_created_at,
        EventKind::Seal.as_u32(),
        Vec::new(),
        seal_content,
    )
    .sign(sender_priv)?;

    let seal_json = seal.to_json()?;
    let wrap_kp = generate_keypair()?;
    let mut wrap_priv = decode_hex_32(&wrap_kp.private_key_hex, NostrError::InvalidPrivateKey)?;

    let wrap_content = match format {
        EnvelopeFormat::LegacyV2 => encrypt_legacy_v2_with_limit(
            &seal_json,
            &wrap_priv,
            wrap_target_bytes,
            max_legacy_ciphertext_bytes,
        ),
        EnvelopeFormat::Nip44V2 => {
            let mut conv_key = nip44::conversation_key(&wrap_priv, wrap_target_bytes)?;
            let enc = nip44::encrypt(&seal_json, &conv_key);
            conv_key.zeroize();
            enc
        }
    };
    let wrap_content = match wrap_content {
        Ok(c) => c,
        Err(e) => {
            wrap_priv.zeroize();
            return Err(e);
        }
    };
    let wrap_created_at = apply_timestamp_randomization(now_unix_secs, randomization)?;

    let res = NostrEvent::new(
        wrap_kp.public_key_hex.clone(),
        wrap_created_at,
        EventKind::GiftWrap.as_u32(),
        vec![vec!["p".to_string(), wrap_target_norm.to_string()]],
        wrap_content,
    )
    .sign(&wrap_priv);
    wrap_priv.zeroize();
    res
}

fn apply_timestamp_randomization(
    now_unix_secs: i64,
    mode: TimestampRandomization,
) -> Result<i64, NostrError> {
    match mode {
        TimestampRandomization::Backdate { max_past_secs } => {
            randomize_nip59_timestamp(now_unix_secs, max_past_secs)
        }
        TimestampRandomization::SymmetricJitter { max_jitter_secs } => {
            if max_jitter_secs <= 0 {
                return Ok(now_unix_secs);
            }
            let span = (max_jitter_secs as u64).saturating_mul(2).saturating_add(1);
            let draw = i128::from(random_u64_below(span)?);
            let offset = (draw - i128::from(max_jitter_secs))
                .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
            Ok(now_unix_secs.saturating_add(offset))
        }
    }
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
/// legacy BitChat `v2:` and standard NIP-17 / NIP-44 v2 envelopes) under the standard 87,472 B cap.
pub fn decrypt_private_message(
    gift_wrap: &NostrEvent,
    recipient_private_key_hex: &str,
) -> Result<DecryptedPrivateMessage, NostrError> {
    decrypt_private_message_with_options(
        gift_wrap,
        recipient_private_key_hex,
        MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
        true,
    )
}

/// Strictly authenticate and decrypt an inbound kind-1059 gift-wrap with an explicit legacy `v2:`
/// ciphertext ceiling (e.g. `MAX_LEGACY_V2_CIPHERTEXT_BYTES` = 640 KiB; NIP-44 v2 remains strictly
/// bounded to `87,472` bytes) and optional skip of outer Schnorr verification when already verified
/// by relay admission.
pub fn decrypt_private_message_with_options(
    gift_wrap: &NostrEvent,
    recipient_private_key_hex: &str,
    max_legacy_ciphertext_bytes: usize,
    verify_outer_signature: bool,
) -> Result<DecryptedPrivateMessage, NostrError> {
    let mut recipient_priv =
        decode_hex_32(recipient_private_key_hex, NostrError::InvalidPrivateKey)?;
    let result = decrypt_private_message_inner(
        gift_wrap,
        recipient_private_key_hex,
        &recipient_priv,
        max_legacy_ciphertext_bytes,
        verify_outer_signature,
    );
    recipient_priv.zeroize();
    result
}

fn decrypt_private_message_inner(
    gift_wrap: &NostrEvent,
    recipient_private_key_hex: &str,
    recipient_priv: &[u8; 32],
    max_legacy_ciphertext_bytes: usize,
    verify_outer_signature: bool,
) -> Result<DecryptedPrivateMessage, NostrError> {
    let recipient_pub = derive_xonly_public_key_hex(recipient_private_key_hex)?;

    // 0. Bound and authenticate outer gift-wrap before decrypting
    let outer_format = detect_format(&gift_wrap.content)?;
    let max_bytes = match outer_format {
        EnvelopeFormat::Nip44V2 => MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
        EnvelopeFormat::LegacyV2 => max_legacy_ciphertext_bytes.min(MAX_LEGACY_V2_CIPHERTEXT_BYTES),
    };
    if gift_wrap.content.len() > max_bytes {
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
    if verify_outer_signature && !gift_wrap.verify_signature() {
        return Err(NostrError::InvalidSignature);
    }

    // 1. Unwrap gift wrap -> seal JSON
    let wrap_pub_bytes = decode_hex_32(&gift_wrap.pubkey, NostrError::InvalidPublicKey)?;
    let seal_json = decrypt_layer(
        &gift_wrap.content,
        recipient_priv,
        &wrap_pub_bytes,
        outer_format,
        max_bytes,
    )?;
    let seal = decode_inner_event(&seal_json, max_bytes)?;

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
    let rumor_json = decrypt_layer(
        &seal.content,
        recipient_priv,
        &seal_pub_bytes,
        inner_format,
        max_bytes,
    )?;
    let rumor = decode_inner_event(&rumor_json, max_bytes)?;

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
                    && rumor.tags[0][1].eq_ignore_ascii_case(&recipient_pub))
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
    max_legacy_bytes: usize,
) -> Result<String, NostrError> {
    match format {
        EnvelopeFormat::LegacyV2 => {
            decrypt_legacy_v2_with_limit(ciphertext, recipient_priv, sender_pub, max_legacy_bytes)
        }
        EnvelopeFormat::Nip44V2 => {
            let mut conv_key = nip44::conversation_key(recipient_priv, sender_pub)?;
            let res = nip44::decrypt(ciphertext, &conv_key);
            conv_key.zeroize();
            res
        }
    }
}

fn decode_inner_event(json: &str, max_bytes: usize) -> Result<NostrEvent, NostrError> {
    if json.len() > max_bytes {
        return Err(NostrError::InvalidCiphertext);
    }
    let mut event = NostrEvent::from_json_with_max_bytes(json, max_bytes)?;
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

/// Best-effort PoW iteration cap for kind-20000 ephemeral geohash chat messages.
pub const EPHEMERAL_GEOHASH_POW_MAX_ITERATIONS: u64 = 2_000_000;

/// Options for building a kind-1 Place Feed / geohash text note.
#[derive(Debug, Clone, Default)]
pub struct GeohashTextNoteOptions {
    pub nickname: Option<String>,
    pub expires_at_secs: Option<i64>,
    pub urgent: bool,
    pub teleported: bool,
    pub reply_to: Option<PlaceFeedThreadReference>,
    pub attachments: Vec<PlaceFeedMediaAttachment>,
    pub extra_tags: Vec<Vec<String>>,
    pub pow_difficulty: u32,
    pub pow_start_nonce: Option<u64>,
    pub pow_max_iterations: Option<u64>,
}

/// Build an unsigned kind-1 geohash / Place Feed text note with canonical tag ordering:
/// `g`, optional `n`, optional `expiration`, optional `t:urgent`, optional `t:teleport`,
/// optional NIP-10 `e` (root/reply) & `p`, up to 4 `imeta`, and optional `extra_tags`.
pub fn build_unsigned_geohash_text_note(
    content: &str,
    geohash: &str,
    sender_pubkey_hex: &str,
    options: &GeohashTextNoteOptions,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let mut tags: Vec<Vec<String>> = vec![vec!["g".to_string(), geohash.to_ascii_lowercase()]];
    if let Some(nick) = options.nickname.as_deref() {
        let trimmed = nick.trim();
        if !trimmed.is_empty() {
            tags.push(vec!["n".to_string(), trimmed.to_string()]);
        }
    }
    if let Some(exp) = options.expires_at_secs {
        if exp > 0 {
            tags.push(vec!["expiration".to_string(), exp.to_string()]);
        }
    }
    if options.urgent {
        tags.push(vec!["t".to_string(), "urgent".to_string()]);
    }
    if options.teleported {
        tags.push(vec!["t".to_string(), "teleport".to_string()]);
    }
    if let Some(ref reply) = options.reply_to {
        let root_id = reply.root_event_id.trim().to_ascii_lowercase();
        if is_valid_hex_identifier(&root_id) {
            tags.push(vec![
                "e".to_string(),
                root_id.clone(),
                String::new(),
                "root".to_string(),
            ]);
            if let Some(ref direct_reply) = reply.reply_event_id {
                let d_low = direct_reply.trim().to_ascii_lowercase();
                if d_low != root_id && is_valid_hex_identifier(&d_low) {
                    tags.push(vec![
                        "e".to_string(),
                        d_low,
                        String::new(),
                        "reply".to_string(),
                    ]);
                }
            }
            if let Some(ref author_pk) = reply.reply_author_pubkey {
                let p_low = author_pk.trim().to_ascii_lowercase();
                if is_valid_hex_identifier(&p_low) {
                    tags.push(vec!["p".to_string(), p_low]);
                }
            }
        }
    }
    for attachment in options
        .attachments
        .iter()
        .take(PLACE_FEED_MAX_ATTACHMENTS_PER_NOTE)
    {
        tags.push(encode_imeta_tag(attachment));
    }
    for extra in &options.extra_tags {
        if !extra.is_empty() {
            tags.push(extra.clone());
        }
    }
    NostrEvent::new(
        sender_pubkey_hex.to_ascii_lowercase(),
        created_at_secs,
        EventKind::TextNote.as_u32(),
        tags,
        content,
    )
    .with_computed_event_id()
}

/// Create a signed kind-1 geohash / Place Feed text note, failing closed if `pow_difficulty > 0`
/// cannot be mined within the iteration budget.
pub fn create_geohash_text_note(
    content: &str,
    geohash: &str,
    sender_private_key_hex: &str,
    options: &GeohashTextNoteOptions,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let sender_priv = decode_hex_32(sender_private_key_hex, NostrError::InvalidPrivateKey)?;
    let sender_pub = derive_xonly_public_key_hex(sender_private_key_hex)?;
    let mut unsigned =
        build_unsigned_geohash_text_note(content, geohash, &sender_pub, options, created_at_secs)?;
    if options.pow_difficulty > 0 {
        let start_nonce = match options.pow_start_nonce {
            Some(n) => n,
            None => random_u64_below(1_000_000)?,
        };
        let budget = options
            .pow_max_iterations
            .unwrap_or_else(|| pow_iteration_budget(options.pow_difficulty));
        match pow_mine_event(&unsigned, options.pow_difficulty, start_nonce, budget)? {
            Some(mined) => unsigned = mined,
            None => return Err(NostrError::PowMiningFailed(options.pow_difficulty)),
        }
    }
    unsigned.sign(&sender_priv)
}

/// Create a signed NIP-25 kind-7 reaction event scoped to `geohash`.
pub fn create_geohash_reaction_event(
    emoji: &str,
    target_event_id: &str,
    target_author_pubkey: Option<&str>,
    geohash: &str,
    sender_private_key_hex: &str,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let sender_priv = decode_hex_32(sender_private_key_hex, NostrError::InvalidPrivateKey)?;
    let sender_pub = derive_xonly_public_key_hex(sender_private_key_hex)?;
    let content = normalize_reaction_content(emoji).unwrap_or_else(|| "❤️".to_string());
    let mut tags = vec![
        vec!["g".to_string(), geohash.to_ascii_lowercase()],
        vec!["e".to_string(), target_event_id.trim().to_ascii_lowercase()],
    ];
    if let Some(author) = target_author_pubkey {
        let norm = author.trim().to_ascii_lowercase();
        if is_valid_hex_identifier(&norm) {
            tags.push(vec!["p".to_string(), norm]);
        }
    }
    NostrEvent::new(
        sender_pub,
        created_at_secs,
        EventKind::Reaction.as_u32(),
        tags,
        content,
    )
    .sign(&sender_priv)
}

/// Create a signed NIP-09 kind-5 deletion event referencing `event_id` and optional `geohash`.
pub fn create_delete_event(
    event_id: &str,
    sender_private_key_hex: &str,
    geohash: Option<&str>,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let sender_priv = decode_hex_32(sender_private_key_hex, NostrError::InvalidPrivateKey)?;
    let sender_pub = derive_xonly_public_key_hex(sender_private_key_hex)?;
    let mut tags = vec![vec!["e".to_string(), event_id.trim().to_ascii_lowercase()]];
    if let Some(gh) = geohash {
        let norm = gh.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            tags.push(vec!["g".to_string(), norm]);
        }
    }
    NostrEvent::new(
        sender_pub,
        created_at_secs,
        EventKind::Deletion.as_u32(),
        tags,
        "",
    )
    .sign(&sender_priv)
}

/// Build an unsigned kind-20000 ephemeral geohash chat message event.
pub fn build_unsigned_ephemeral_geohash_event(
    content: &str,
    geohash: &str,
    sender_pubkey_hex: &str,
    nickname: Option<&str>,
    teleported: bool,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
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
        sender_pubkey_hex.to_ascii_lowercase(),
        now_unix_secs,
        EventKind::EphemeralEvent.as_u32(),
        tags,
        content,
    )
    .with_computed_event_id()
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
    build_unsigned_ephemeral_geohash_event(
        content,
        geohash,
        &sender_pub,
        nickname,
        teleported,
        now_unix_secs,
    )?
    .sign(&sender_priv)
}

/// Create a signed kind-20000 ephemeral geohash message with best-effort NIP-13 PoW:
/// if mining does not find a nonce within `max_iterations` (default `2_000_000`), falls back
/// cleanly to signing without a `nonce` tag.
#[allow(clippy::too_many_arguments)]
pub fn create_ephemeral_geohash_event_with_pow(
    content: &str,
    geohash: &str,
    sender_private_key_hex: &str,
    nickname: Option<&str>,
    teleported: bool,
    pow_difficulty: u32,
    pow_start_nonce: Option<u64>,
    pow_max_iterations: Option<u64>,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let sender_priv = decode_hex_32(sender_private_key_hex, NostrError::InvalidPrivateKey)?;
    let sender_pub = derive_xonly_public_key_hex(sender_private_key_hex)?;
    let unsigned = build_unsigned_ephemeral_geohash_event(
        content,
        geohash,
        &sender_pub,
        nickname,
        teleported,
        now_unix_secs,
    )?;
    if pow_difficulty > 0 {
        let start_nonce = match pow_start_nonce {
            Some(n) => n,
            None => random_u64_below(1_000_000)?,
        };
        let budget = pow_max_iterations.unwrap_or(EPHEMERAL_GEOHASH_POW_MAX_ITERATIONS);
        if let Some(mined) = pow_mine_event(&unsigned, pow_difficulty, start_nonce, budget)? {
            return mined.sign(&sender_priv);
        }
    }
    unsigned.sign(&sender_priv)
}

/// Create a signed Mesh Bridge rendezvous message event (kind 20000) with `["r", cell]`,
/// optional `["n", nickname]`, and optional `["m", stable_id, mesh_sender_id, mesh_ts_ms]`
/// cross-transport correlation tag matching Android & iOS byte-for-byte.
pub fn create_bridge_mesh_event(
    content: &str,
    cell: &str,
    sender_private_key_hex: &str,
    nickname: Option<&str>,
    mesh_sender_id: Option<&str>,
    mesh_timestamp_ms: Option<u64>,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let sender_priv = decode_hex_32(sender_private_key_hex, NostrError::InvalidPrivateKey)?;
    let sender_pub = derive_xonly_public_key_hex(sender_private_key_hex)?;
    let mut tags = vec![vec!["r".to_string(), cell.to_string()]];
    if let Some(nick) = nickname {
        let trimmed = nick.trim();
        if !trimmed.is_empty() {
            tags.push(vec!["n".to_string(), trimmed.to_string()]);
        }
    }
    if let (Some(sender_id), Some(ts_ms)) = (mesh_sender_id, mesh_timestamp_ms) {
        let trimmed_sender = sender_id.trim();
        if !trimmed_sender.is_empty() {
            let stable_id = bitchat_wire::mesh_message_stable_id(trimmed_sender, ts_ms, content);
            tags.push(vec![
                "m".to_string(),
                stable_id,
                trimmed_sender.to_string(),
                ts_ms.to_string(),
            ]);
        }
    }
    NostrEvent::new(
        sender_pub,
        created_at_secs,
        EventKind::EphemeralEvent.as_u32(),
        tags,
        content,
    )
    .sign(&sender_priv)
}

/// Create a signed Mesh Bridge presence heartbeat event (kind 20001): empty content, `[["r", cell]]`.
pub fn create_bridge_presence_event(
    cell: &str,
    sender_private_key_hex: &str,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let sender_priv = decode_hex_32(sender_private_key_hex, NostrError::InvalidPrivateKey)?;
    let sender_pub = derive_xonly_public_key_hex(sender_private_key_hex)?;
    NostrEvent::new(
        sender_pub,
        created_at_secs,
        EventKind::GeohashPresence.as_u32(),
        vec![vec!["r".to_string(), cell.to_string()]],
        "",
    )
    .sign(&sender_priv)
}

/// Create a signed store-and-forward Courier Drop event (kind 1401): standard base64 payload,
/// `[["x", recipient_tag_hex], ["expiration", expires_at_secs]]`.
pub fn create_courier_drop_event(
    envelope: &[u8],
    recipient_tag_hex: &str,
    expires_at_secs: i64,
    sender_private_key_hex: &str,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let sender_priv = decode_hex_32(sender_private_key_hex, NostrError::InvalidPrivateKey)?;
    let sender_pub = derive_xonly_public_key_hex(sender_private_key_hex)?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(envelope);
    let tags = vec![
        vec![
            "x".to_string(),
            recipient_tag_hex.trim().to_ascii_lowercase(),
        ],
        vec!["expiration".to_string(), expires_at_secs.to_string()],
    ];
    NostrEvent::new(
        sender_pub,
        created_at_secs,
        EventKind::CourierDrop.as_u32(),
        tags,
        encoded,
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

#[cfg(test)]
mod event_builder_tests {
    use super::*;
    use crate::pow::validate_difficulty;

    #[test]
    fn geohash_text_note_encodes_canonical_tags_and_fail_closed_pow() {
        let kp = generate_keypair().unwrap();
        let root_id = "aa".repeat(32);
        let reply_id = "bb".repeat(32);
        let author_pk = "cc".repeat(32);
        let hash = "0123456789abcdef".repeat(4);
        let opts = GeohashTextNoteOptions {
            nickname: Some("  maple  ".into()),
            expires_at_secs: Some(1_800_000_000),
            urgent: true,
            teleported: true,
            reply_to: Some(PlaceFeedThreadReference {
                root_event_id: root_id.clone(),
                reply_event_id: Some(reply_id.clone()),
                reply_author_pubkey: Some(author_pk.clone()),
            }),
            attachments: vec![PlaceFeedMediaAttachment {
                url: format!("https://blossom.example/{hash}.jpg"),
                mime_type: "image/jpeg".into(),
                sha256_hex: hash,
                size_bytes: Some(12_345),
                dimensions: Some("800x600".into()),
            }],
            pow_difficulty: 4,
            pow_start_nonce: Some(0),
            pow_max_iterations: Some(10_000),
            ..Default::default()
        };
        let ev = create_geohash_text_note(
            "hello place",
            "U4PRUYDQ",
            &kp.private_key_hex,
            &opts,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(ev.kind, EventKind::TextNote.as_u32());
        assert!(ev.verify_signature());
        assert!(validate_difficulty(&ev, 4));
        assert_eq!(ev.tags[0], vec!["g", "u4pruydq"]);
        assert_eq!(ev.tags[1], vec!["n", "maple"]);
        assert_eq!(ev.tags[2], vec!["expiration", "1800000000"]);
        assert_eq!(ev.tags[3], vec!["t", "urgent"]);
        assert_eq!(ev.tags[4], vec!["t", "teleport"]);
        assert_eq!(ev.tags[5], vec!["e", &root_id, "", "root"]);
        assert_eq!(ev.tags[6], vec!["e", &reply_id, "", "reply"]);
        assert_eq!(ev.tags[7], vec!["p", &author_pk]);
        assert_eq!(ev.tags[8][0], "imeta");

        // Fail closed when PoW budget is exhausted (difficulty 20 in 2 iterations).
        let impossible = GeohashTextNoteOptions {
            pow_difficulty: 20,
            pow_start_nonce: Some(0),
            pow_max_iterations: Some(2),
            ..Default::default()
        };
        assert_eq!(
            create_geohash_text_note(
                "fail",
                "u4pruy",
                &kp.private_key_hex,
                &impossible,
                1_700_000_000
            ),
            Err(NostrError::PowMiningFailed(20))
        );
    }

    #[test]
    fn ephemeral_geohash_with_pow_falls_back_cleanly_when_budget_exhausted() {
        let kp = generate_keypair().unwrap();
        let mined = create_ephemeral_geohash_event_with_pow(
            "hi",
            "u4pruy",
            &kp.private_key_hex,
            Some("alice"),
            false,
            4,
            Some(0),
            Some(10_000),
            1_700_000_000,
        )
        .unwrap();
        assert!(mined.verify_signature());
        assert!(validate_difficulty(&mined, 4));

        // Exhausted budget signs without nonce (best-effort fail-open).
        let unmined = create_ephemeral_geohash_event_with_pow(
            "hi",
            "u4pruy",
            &kp.private_key_hex,
            Some("alice"),
            true,
            24,
            Some(0),
            Some(2),
            1_700_000_000,
        )
        .unwrap();
        assert!(unmined.verify_signature());
        assert!(!crate::pow::has_nonce(&unmined));
        assert!(unmined.tags.contains(&vec!["t".into(), "teleport".into()]));
    }

    #[test]
    fn reaction_delete_bridge_and_courier_builders_match_spec() {
        let kp = generate_keypair().unwrap();
        let target_id = "ab".repeat(32);
        let rx = create_geohash_reaction_event(
            "invalid",
            &target_id,
            Some(&kp.public_key_hex),
            "U4PRUY",
            &kp.private_key_hex,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(rx.kind, EventKind::Reaction.as_u32());
        assert_eq!(rx.content, "❤️");
        assert!(rx.verify_signature());
        assert_eq!(rx.tags[0], vec!["g", "u4pruy"]);
        assert_eq!(rx.tags[1], vec!["e", &target_id]);
        assert_eq!(rx.tags[2], vec!["p", &kp.public_key_hex]);

        let del = create_delete_event(
            &target_id,
            &kp.private_key_hex,
            Some("U4PRUY"),
            1_700_000_001,
        )
        .unwrap();
        assert_eq!(del.kind, EventKind::Deletion.as_u32());
        assert!(del.content.is_empty());
        assert!(del.verify_signature());
        assert_eq!(del.tags, vec![vec!["e", &target_id], vec!["g", "u4pruy"]]);

        let bridge = create_bridge_mesh_event(
            "hello mesh",
            "u4pruy",
            &kp.private_key_hex,
            Some("bob"),
            Some("0102030405060708"),
            Some(1_700_000_000_000),
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(bridge.kind, EventKind::EphemeralEvent.as_u32());
        assert!(bridge.verify_signature());
        let expected_stable = bitchat_wire::mesh_message_stable_id(
            "0102030405060708",
            1_700_000_000_000,
            "hello mesh",
        );
        assert_eq!(bridge.tags[0], vec!["r", "u4pruy"]);
        assert_eq!(bridge.tags[1], vec!["n", "bob"]);
        assert_eq!(
            bridge.tags[2],
            vec!["m", &expected_stable, "0102030405060708", "1700000000000"]
        );

        let pres =
            create_bridge_presence_event("u4pruy", &kp.private_key_hex, 1_700_000_000).unwrap();
        assert_eq!(pres.kind, EventKind::GeohashPresence.as_u32());
        assert!(pres.content.is_empty());
        assert_eq!(pres.tags, vec![vec!["r", "u4pruy"]]);
        assert!(pres.verify_signature());

        let drop_ev = create_courier_drop_event(
            &[1, 2, 3, 4],
            "AABBCC",
            1_700_003_600,
            &kp.private_key_hex,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(drop_ev.kind, EventKind::CourierDrop.as_u32());
        assert_eq!(drop_ev.content, "AQIDBA==");
        assert_eq!(
            drop_ev.tags,
            vec![vec!["x", "aabbcc"], vec!["expiration", "1700003600"]]
        );
        assert!(drop_ev.verify_signature());
    }
}
