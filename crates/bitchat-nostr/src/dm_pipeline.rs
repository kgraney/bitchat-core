//! Sans-I/O Nostr DM inbound classifier, monotonic standard NIP-17 rumor clock, and outbound
//! DM/ACK/favorite routing planner unifying Android (`NostrDirectMessageHandler.kt`,
//! `NostrTransport.kt`, `AccountNostrConversations.kt`) and iOS (`NostrInboundPipeline.swift`,
//! `NostrTransport.swift`).

use std::collections::{HashMap, VecDeque};

use sha2::{Digest, Sha256};

use bitchat_wire::{
    validate_incoming_file_packet, FilePacket, MessageType, NoisePayload, NoisePayloadType,
    PrivateMessagePacket,
};

use crate::bech32::encode_npub;
use crate::embedded::{decode_embedded_bitchat, BITCHAT_EMBEDDED_PREFIX};
use crate::event::NostrEvent;
use crate::friend_invite::is_favorite_control_content;
use crate::interop::{NostrEventDeduplicator, NostrPeerWireMode};
use crate::legacy_v2::MAX_LEGACY_V2_CIPHERTEXT_BYTES;
use crate::policy::{
    is_acceptable_gift_wrap_timestamp, DM_MAX_CLOCK_SKEW_SECS, DM_SUBSCRIBE_LOOKBACK_SECS,
};
use crate::protocol::{
    decrypt_private_message_with_options, geodm_conversation_key, is_gift_wrap_addressed_to,
    nip17_fallback_message_id, DecryptedPrivateMessage, EnvelopeFormat,
};

pub const DM_NOTIFICATION_WINDOW_SECS: i64 = 86_400;
pub const MAX_STANDARD_NIP17_PLAINTEXT_BYTES: usize = 16_384;
pub const MAX_TRACKED_RUMOR_TIMES: usize = 64;
pub const DM_READ_ACK_INTERVAL_MS: u64 = 350;
pub const DM_OUTBOX_MESSAGE_TTL_MS: u64 = 86_400_000;

/// Returns `true` iff `content` is valid for a plain (non-BitChat-embedded) NIP-17 DM:
/// - Does not start with `bitchat1:` or `verify:`
/// - Is not blank (Unicode whitespace)
/// - Fits within `16_384` UTF-8 bytes
pub fn is_acceptable_plain_nip17_content(content: &str) -> bool {
    !content.starts_with(BITCHAT_EMBEDDED_PREFIX)
        && !content.starts_with("verify:")
        && !content.trim().is_empty()
        && content.len() <= MAX_STANDARD_NIP17_PLAINTEXT_BYTES
}

/// Derives the canonical message ID for a standard NIP-17 rumor:
/// lowercased 64-hex `rumor_id` if valid, otherwise deterministic `nip17_fallback_message_id`.
pub fn derive_standard_nip17_message_id(
    rumor_id: Option<&str>,
    sender_pubkey_hex: &str,
    rumor_timestamp_secs: i64,
    content: &str,
) -> String {
    if let Some(raw) = rumor_id {
        let candidate = raw.trim().to_ascii_lowercase();
        if candidate.len() == 64 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
            return candidate;
        }
    }
    nip17_fallback_message_id(sender_pubkey_hex, rumor_timestamp_secs, content)
}

/// Formats a 64-hex pubkey as a shortened `npub1xxxx…yyyy` display label.
pub fn short_npub(pubkey_hex: &str) -> Option<String> {
    let trimmed = pubkey_hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = hex::decode(trimmed).ok()?;
    let raw: [u8; 32] = bytes.try_into().ok()?;
    let npub = encode_npub(&raw).ok()?;
    let chars: Vec<char> = npub.chars().collect();
    if chars.len() < 13 {
        return Some(npub);
    }
    let prefix: String = chars[..9].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    Some(format!("{prefix}…{suffix}"))
}

/// Returns whether an account DM peer's wire mode supports sending BitChat private media markers.
pub const fn allows_private_media_over_nostr(mode: Option<NostrPeerWireMode>) -> bool {
    !matches!(mode, Some(NostrPeerWireMode::StandardNip17Plaintext))
}

/// Returns whether an account DM peer's wire mode supports sending BitChat encoded reactions.
pub const fn allows_reaction_over_nostr(mode: Option<NostrPeerWireMode>) -> bool {
    !matches!(mode, Some(NostrPeerWireMode::StandardNip17Plaintext))
}

/// Returns whether an account DM peer's wire mode supports BitChat DELIVERED/READ/FAVORITE controls.
pub const fn allows_bitchat_controls_over_nostr(mode: Option<NostrPeerWireMode>) -> bool {
    !matches!(mode, Some(NostrPeerWireMode::StandardNip17Plaintext))
}

/// Selects the BitChat outer envelope format for an account peer.
/// Never upgrades to NIP-44 v2 without prior observed NIP-44 v2 evidence.
pub const fn envelope_format_for_account_peer(mode: Option<NostrPeerWireMode>) -> EnvelopeFormat {
    match mode {
        Some(NostrPeerWireMode::BitchatNip44V2) => EnvelopeFormat::Nip44V2,
        Some(NostrPeerWireMode::BitchatLegacyV2)
        | Some(NostrPeerWireMode::StandardNip17Plaintext)
        | None => EnvelopeFormat::LegacyV2,
    }
}

/// Checks whether an inbound rumor timestamp is recent enough (`<= 24h`) to trigger a notification.
pub const fn is_dm_recent_for_notification(rumor_timestamp_secs: i64, now_secs: i64) -> bool {
    now_secs.saturating_sub(rumor_timestamp_secs) <= DM_NOTIFICATION_WINDOW_SECS
}

/// Checks whether a decrypted rumor timestamp falls inside `[now - lookback - skew, now + skew]`.
pub fn is_plausible_rumor_timestamp_with_lookback(
    rumor_timestamp_secs: i64,
    now_secs: i64,
    lookback_secs: i64,
) -> bool {
    let age = i128::from(now_secs) - i128::from(rumor_timestamp_secs);
    let max_age = i128::from(lookback_secs.max(0)) + i128::from(DM_MAX_CLOCK_SKEW_SECS);
    age >= -i128::from(DM_MAX_CLOCK_SKEW_SECS) && age <= max_age
}

// ---------------------------------------------------------------------------
// 1. Monotonic Standard NIP-17 Rumor Timestamp LRU Clock
// ---------------------------------------------------------------------------

/// Bounded LRU clock (`MAX_TRACKED_RUMOR_TIMES = 64`) keyed by `SHA256(lower(recipient)|content)`
/// so repeated identical plain NIP-17 messages within the same second receive strictly increasing
/// `created_at` timestamps and distinct NIP-01 rumor IDs without retaining plaintext in memory.
#[derive(Debug, Clone)]
pub struct StandardRumorClock {
    capacity: usize,
    order: VecDeque<[u8; 32]>,
    timestamps: HashMap<[u8; 32], i64>,
}

/// Furthest ahead of the current time a repeated message may be dated. An earlier send dated later
/// than this came from a wrong clock; following it would make recipients reject the message.
const MAX_RUMOR_CLOCK_LEAD_SECS: i64 = 300;

impl Default for StandardRumorClock {
    fn default() -> Self {
        Self::new(MAX_TRACKED_RUMOR_TIMES)
    }
}

impl StandardRumorClock {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            order: VecDeque::new(),
            timestamps: HashMap::new(),
        }
    }

    pub fn next_created_at(
        &mut self,
        recipient_pubkey_hex: &str,
        content: &str,
        now_secs: i64,
    ) -> i64 {
        let mut hasher = Sha256::new();
        hasher.update(recipient_pubkey_hex.trim().to_ascii_lowercase().as_bytes());
        hasher.update(b"|");
        hasher.update(content.as_bytes());
        let key: [u8; 32] = hasher.finalize().into();

        let next_ts = match self.timestamps.get(&key) {
            Some(&prev)
                if prev >= now_secs
                    && prev.saturating_sub(now_secs) < MAX_RUMOR_CLOCK_LEAD_SECS =>
            {
                prev.saturating_add(1)
            }
            _ => now_secs,
        };

        if self.timestamps.contains_key(&key) {
            self.order.retain(|k| k != &key);
        } else if self.timestamps.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.timestamps.remove(&evicted);
            }
        }
        self.order.push_back(key);
        self.timestamps.insert(key, next_ts);
        next_ts
    }

    pub fn len(&self) -> usize {
        self.timestamps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.timestamps.is_empty()
    }

    pub fn clear(&mut self) {
        self.order.clear();
        self.timestamps.clear();
    }
}

// ---------------------------------------------------------------------------
// 2. Inbound DM Classifier (Verify-Before-Dedup + Account/Geohash Isolation)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NostrDmDropReason {
    WrongRecipient,
    Duplicate,
    InvalidOuterSignature,
    InvalidOuterTimestamp,
    DecryptionFailed,
    ImplausibleRumorTimestamp,
    SenderBlocked,
    GeohashSelfCopy,
    InvalidPlainNip17Content,
    OwnOutgoingRumorEcho,
    MissingSelfCopyRecipient,
    SelfCopyPeerBlocked,
    AccountGeohashCollision,
    GeohashRequiresBitChatEnvelope,
    InvalidEmbeddedPayload,
    GroupForbiddenOnGeohash,
    UnsupportedPacketType,
    FavoriteForbiddenOnGeohash,
    BlankPrivateMessage,
    InvalidFilePacket,
    UnsupportedNoisePayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NostrDmInboundContext {
    pub local_pubkey_hex: String,
    pub geohash: Option<String>,
    pub now_secs: i64,
    /// Rumor lookback window in seconds (default `172_800` for Android, `86_400` for iOS).
    pub rumor_lookback_secs: i64,
    /// Whether the sender pubkey is blocked (checked after decrypt, before classification).
    pub is_sender_blocked: bool,
    /// For self-copy events: whether `rumor_id` matches an own outgoing rumor already recorded.
    pub is_own_outgoing_rumor: bool,
    /// For self-copy events: whether the peer recipient is blocked.
    pub is_self_copy_peer_blocked: bool,
    /// For self-copy events: whether `peer_conv_key` is claimed by a geohash conversation.
    pub is_self_copy_geohash_collision: bool,
    /// For self-copy events: peer's currently recorded wire mode (if any).
    pub existing_peer_wire_mode: Option<NostrPeerWireMode>,
    /// For self-copy events: whether the peer is a known favorite with a Noise static key.
    pub self_copy_peer_has_favorite_noise_key: bool,
}

impl NostrDmInboundContext {
    pub fn account(local_pubkey_hex: String, now_secs: i64) -> Self {
        Self {
            local_pubkey_hex,
            geohash: None,
            now_secs,
            rumor_lookback_secs: DM_SUBSCRIBE_LOOKBACK_SECS,
            is_sender_blocked: false,
            is_own_outgoing_rumor: false,
            is_self_copy_peer_blocked: false,
            is_self_copy_geohash_collision: false,
            existing_peer_wire_mode: None,
            self_copy_peer_has_favorite_noise_key: false,
        }
    }

    pub fn geohash(local_pubkey_hex: String, geohash: String, now_secs: i64) -> Self {
        Self {
            geohash: Some(geohash),
            ..Self::account(local_pubkey_hex, now_secs)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NostrDmInboundAction {
    Drop(NostrDmDropReason),
    SelfCopyHistory {
        peer_pubkey_hex: String,
        peer_conv_key: String,
        message_id: String,
        content: String,
        rumor_timestamp_secs: i64,
        record_wire_mode: Option<NostrPeerWireMode>,
    },
    StandardNip17Plaintext {
        sender_pubkey_hex: String,
        conv_key: String,
        message_id: String,
        content: String,
        rumor_timestamp_secs: i64,
        recent_for_notification: bool,
    },
    GroupMessage {
        sender_pubkey_hex: String,
        payload: Vec<u8>,
        detected_wire_mode: NostrPeerWireMode,
        rumor_timestamp_secs: i64,
    },
    GroupState {
        sender_pubkey_hex: String,
        payload_type: NoisePayloadType,
        data: Vec<u8>,
        detected_wire_mode: NostrPeerWireMode,
        rumor_timestamp_secs: i64,
    },
    PrivateMessage {
        sender_pubkey_hex: String,
        conv_key: String,
        is_geohash_dm: bool,
        geohash: Option<String>,
        message_id: String,
        content: String,
        rumor_timestamp_secs: i64,
        detected_wire_mode: Option<NostrPeerWireMode>,
        should_emit_ack: bool,
        recent_for_notification: bool,
    },
    FavoriteControl {
        sender_pubkey_hex: String,
        conv_key: String,
        content: String,
        rumor_timestamp_secs: i64,
        detected_wire_mode: NostrPeerWireMode,
        recent_for_notification: bool,
    },
    DeliveryAck {
        sender_pubkey_hex: String,
        conv_key: String,
        is_geohash_dm: bool,
        message_id: String,
        detected_wire_mode: Option<NostrPeerWireMode>,
    },
    ReadReceipt {
        sender_pubkey_hex: String,
        conv_key: String,
        is_geohash_dm: bool,
        message_id: String,
        detected_wire_mode: Option<NostrPeerWireMode>,
    },
    FileTransfer {
        sender_pubkey_hex: String,
        conv_key: String,
        is_geohash_dm: bool,
        geohash: Option<String>,
        file_name: String,
        file_size: u64,
        mime_type: String,
        content: Vec<u8>,
        rumor_timestamp_secs: i64,
        detected_wire_mode: Option<NostrPeerWireMode>,
    },
}

/// Step 1 of inbound DM processing (verify-before-dedup + decrypt + timestamp validation).
///
/// Runs BEFORE host blocklist / self-copy lookups so forged or misaddressed events NEVER poison
/// the deduplicator and NEVER touch peer state.
///
/// An event rejected for its timestamp is not remembered either: our clock may be the wrong one,
/// and once it is corrected the event must not be dropped as a duplicate. A caller that keeps its
/// own duplicate filter in front must forget the ID too (see `RelayInboundAdmissionGate::forget_event`).
pub fn preflight_and_decrypt_dm_gift_wrap(
    gift_wrap: &NostrEvent,
    recipient_private_key_hex: &str,
    recipient_pubkey_hex: &str,
    dedup: &mut NostrEventDeduplicator,
    now_secs: i64,
    rumor_lookback_secs: i64,
) -> Result<DecryptedPrivateMessage, NostrDmDropReason> {
    if !is_gift_wrap_addressed_to(gift_wrap, recipient_pubkey_hex) {
        return Err(NostrDmDropReason::WrongRecipient);
    }
    if dedup.contains(&gift_wrap.id) {
        return Err(NostrDmDropReason::Duplicate);
    }
    if !gift_wrap.verify_signature() {
        return Err(NostrDmDropReason::InvalidOuterSignature);
    }
    if !is_acceptable_gift_wrap_timestamp(gift_wrap.created_at, now_secs) {
        return Err(NostrDmDropReason::InvalidOuterTimestamp);
    }
    let decrypted = decrypt_private_message_with_options(
        gift_wrap,
        recipient_private_key_hex,
        MAX_LEGACY_V2_CIPHERTEXT_BYTES,
        false, // Outer Schnorr signature already verified above.
    )
    .map_err(|_| {
        dedup.is_duplicate(&gift_wrap.id);
        NostrDmDropReason::DecryptionFailed
    })?;

    if !is_plausible_rumor_timestamp_with_lookback(
        decrypted.timestamp,
        now_secs,
        rumor_lookback_secs,
    ) {
        return Err(NostrDmDropReason::ImplausibleRumorTimestamp);
    }
    dedup.is_duplicate(&gift_wrap.id);
    Ok(decrypted)
}

/// Step 2 of inbound DM processing: classifies an already-verified, decrypted NIP-17/legacy DM
/// enforcing strict Account-vs-Geohash isolation, linked-device `bitchat-wire` hint rules,
/// `STANDARD_NIP17_PLAINTEXT` ACK suppression, and favorite-over-geohash rejection.
pub fn classify_decrypted_dm(
    decrypted: &DecryptedPrivateMessage,
    ctx: &NostrDmInboundContext,
) -> NostrDmInboundAction {
    let sender_pubkey = decrypted.sender_pubkey.trim().to_ascii_lowercase();
    let local_pubkey = ctx.local_pubkey_hex.trim().to_ascii_lowercase();
    let geohash_opt = ctx
        .geohash
        .as_deref()
        .map(str::trim)
        .filter(|g| !g.is_empty())
        .map(str::to_ascii_lowercase);
    let is_geohash_dm = geohash_opt.is_some();

    if ctx.is_sender_blocked {
        return NostrDmInboundAction::Drop(NostrDmDropReason::SenderBlocked);
    }

    // 1. Self-copy handling (linked devices / multi-client sent history).
    if sender_pubkey == local_pubkey {
        if is_geohash_dm {
            return NostrDmInboundAction::Drop(NostrDmDropReason::GeohashSelfCopy);
        }
        if !is_acceptable_plain_nip17_content(&decrypted.content) {
            return NostrDmInboundAction::Drop(NostrDmDropReason::InvalidPlainNip17Content);
        }
        if ctx.is_own_outgoing_rumor {
            return NostrDmInboundAction::Drop(NostrDmDropReason::OwnOutgoingRumorEcho);
        }
        let Some(peer_pubkey) = decrypted.first_peer_recipient_pubkey(&local_pubkey) else {
            return NostrDmInboundAction::Drop(NostrDmDropReason::MissingSelfCopyRecipient);
        };
        if ctx.is_self_copy_peer_blocked {
            return NostrDmInboundAction::Drop(NostrDmDropReason::SelfCopyPeerBlocked);
        }
        let peer_prefix: String = peer_pubkey.chars().take(16).collect();
        let peer_conv_key = format!("nostr_{peer_prefix}");
        if ctx.is_self_copy_geohash_collision {
            return NostrDmInboundAction::Drop(NostrDmDropReason::AccountGeohashCollision);
        }

        let record_wire_mode = match decrypted.wire_mode_hint().as_deref() {
            Some("bitchatNIP44v2") => Some(NostrPeerWireMode::BitchatNip44V2),
            Some("bitchatLegacyV2") => Some(NostrPeerWireMode::BitchatLegacyV2),
            _ => {
                if ctx.existing_peer_wire_mode.is_none()
                    && !ctx.self_copy_peer_has_favorite_noise_key
                {
                    Some(NostrPeerWireMode::StandardNip17Plaintext)
                } else {
                    None
                }
            }
        };

        let message_id = decrypted.original_message_id().unwrap_or_else(|| {
            derive_standard_nip17_message_id(
                Some(decrypted.rumor_id.as_str()).filter(|s| !s.is_empty()),
                &local_pubkey,
                decrypted.timestamp,
                &decrypted.content,
            )
        });

        return NostrDmInboundAction::SelfCopyHistory {
            peer_pubkey_hex: peer_pubkey,
            peer_conv_key,
            message_id,
            content: decrypted.content.clone(),
            rumor_timestamp_secs: decrypted.timestamp,
            record_wire_mode,
        };
    }

    let conv_key = match geohash_opt.as_deref() {
        Some(gh) => geodm_conversation_key(&sender_pubkey, gh),
        None => {
            let prefix: String = sender_pubkey.chars().take(16).collect();
            format!("nostr_{prefix}")
        }
    };
    let recent = is_dm_recent_for_notification(decrypted.timestamp, ctx.now_secs);

    // 2. Non-BitChat plaintext path: strictly NIP-44 v2 Account DM only (never accepted on Geohash DM
    //    and never upgraded from LegacyV2 without observed NIP-44 v2 evidence).
    if !decrypted.content.starts_with(BITCHAT_EMBEDDED_PREFIX) {
        if is_geohash_dm {
            return NostrDmInboundAction::Drop(NostrDmDropReason::GeohashRequiresBitChatEnvelope);
        }
        if decrypted.format != EnvelopeFormat::Nip44V2 {
            return NostrDmInboundAction::Drop(NostrDmDropReason::InvalidEmbeddedPayload);
        }
        if !is_acceptable_plain_nip17_content(&decrypted.content) {
            return NostrDmInboundAction::Drop(NostrDmDropReason::InvalidPlainNip17Content);
        }
        let message_id = derive_standard_nip17_message_id(
            Some(decrypted.rumor_id.as_str()).filter(|s| !s.is_empty()),
            &sender_pubkey,
            decrypted.timestamp,
            &decrypted.content,
        );
        return NostrDmInboundAction::StandardNip17Plaintext {
            sender_pubkey_hex: sender_pubkey,
            conv_key,
            message_id,
            content: decrypted.content.clone(),
            rumor_timestamp_secs: decrypted.timestamp,
            recent_for_notification: recent,
        };
    }

    // 3. BitChat-embedded `bitchat1:` envelope path.
    let Ok(packet) = decode_embedded_bitchat(&decrypted.content) else {
        return NostrDmInboundAction::Drop(NostrDmDropReason::InvalidEmbeddedPayload);
    };
    let detected_mode = if decrypted.format == EnvelopeFormat::Nip44V2 {
        NostrPeerWireMode::BitchatNip44V2
    } else {
        NostrPeerWireMode::BitchatLegacyV2
    };

    if packet.packet_type == MessageType::GroupMessage.as_u8() {
        if is_geohash_dm {
            return NostrDmInboundAction::Drop(NostrDmDropReason::GroupForbiddenOnGeohash);
        }
        return NostrDmInboundAction::GroupMessage {
            sender_pubkey_hex: sender_pubkey,
            payload: packet.payload,
            detected_wire_mode: detected_mode,
            rumor_timestamp_secs: decrypted.timestamp,
        };
    }

    if packet.packet_type != MessageType::NoiseEncrypted.as_u8() {
        return NostrDmInboundAction::Drop(NostrDmDropReason::UnsupportedPacketType);
    }

    let Ok(noise_payload) = NoisePayload::decode(&packet.payload) else {
        return NostrDmInboundAction::Drop(NostrDmDropReason::InvalidEmbeddedPayload);
    };

    match noise_payload.payload_type {
        NoisePayloadType::GroupInvite | NoisePayloadType::GroupKeyUpdate => {
            if is_geohash_dm {
                return NostrDmInboundAction::Drop(NostrDmDropReason::GroupForbiddenOnGeohash);
            }
            NostrDmInboundAction::GroupState {
                sender_pubkey_hex: sender_pubkey,
                payload_type: noise_payload.payload_type,
                data: noise_payload.data,
                detected_wire_mode: detected_mode,
                rumor_timestamp_secs: decrypted.timestamp,
            }
        }
        NoisePayloadType::PrivateMessage => {
            let Ok(pm) = PrivateMessagePacket::decode(&noise_payload.data) else {
                return NostrDmInboundAction::Drop(NostrDmDropReason::InvalidEmbeddedPayload);
            };
            if is_favorite_control_content(&pm.content) {
                if is_geohash_dm {
                    return NostrDmInboundAction::Drop(
                        NostrDmDropReason::FavoriteForbiddenOnGeohash,
                    );
                }
                return NostrDmInboundAction::FavoriteControl {
                    sender_pubkey_hex: sender_pubkey,
                    conv_key,
                    content: pm.content,
                    rumor_timestamp_secs: decrypted.timestamp,
                    detected_wire_mode: detected_mode,
                    recent_for_notification: recent,
                };
            }
            if pm.content.trim().is_empty() {
                return NostrDmInboundAction::Drop(NostrDmDropReason::BlankPrivateMessage);
            }
            NostrDmInboundAction::PrivateMessage {
                sender_pubkey_hex: sender_pubkey,
                conv_key,
                is_geohash_dm,
                geohash: geohash_opt,
                message_id: pm.message_id,
                content: pm.content,
                rumor_timestamp_secs: decrypted.timestamp,
                detected_wire_mode: if is_geohash_dm {
                    None
                } else {
                    Some(detected_mode)
                },
                should_emit_ack: true,
                recent_for_notification: recent,
            }
        }
        NoisePayloadType::Delivered => {
            let Ok(message_id) = String::from_utf8(noise_payload.data) else {
                return NostrDmInboundAction::Drop(NostrDmDropReason::InvalidEmbeddedPayload);
            };
            if message_id.is_empty() {
                return NostrDmInboundAction::Drop(NostrDmDropReason::InvalidEmbeddedPayload);
            }
            NostrDmInboundAction::DeliveryAck {
                sender_pubkey_hex: sender_pubkey,
                conv_key,
                is_geohash_dm,
                message_id,
                detected_wire_mode: if is_geohash_dm {
                    None
                } else {
                    Some(detected_mode)
                },
            }
        }
        NoisePayloadType::ReadReceipt => {
            let Ok(message_id) = String::from_utf8(noise_payload.data) else {
                return NostrDmInboundAction::Drop(NostrDmDropReason::InvalidEmbeddedPayload);
            };
            if message_id.is_empty() {
                return NostrDmInboundAction::Drop(NostrDmDropReason::InvalidEmbeddedPayload);
            }
            NostrDmInboundAction::ReadReceipt {
                sender_pubkey_hex: sender_pubkey,
                conv_key,
                is_geohash_dm,
                message_id,
                detected_wire_mode: if is_geohash_dm {
                    None
                } else {
                    Some(detected_mode)
                },
            }
        }
        NoisePayloadType::PrivateFile => {
            let Ok(file_pkt) = FilePacket::decode(&noise_payload.data) else {
                return NostrDmInboundAction::Drop(NostrDmDropReason::InvalidFilePacket);
            };
            if validate_incoming_file_packet(&file_pkt).is_err() {
                return NostrDmInboundAction::Drop(NostrDmDropReason::InvalidFilePacket);
            }
            let file_size = file_pkt.file_size.unwrap_or(file_pkt.content.len() as u64);
            let file_name = file_pkt.file_name.unwrap_or_default();
            let mime_type = file_pkt
                .mime_type
                .unwrap_or_else(|| "application/octet-stream".to_string());
            NostrDmInboundAction::FileTransfer {
                sender_pubkey_hex: sender_pubkey,
                conv_key,
                is_geohash_dm,
                geohash: geohash_opt,
                file_name,
                file_size,
                mime_type,
                content: file_pkt.content,
                rumor_timestamp_secs: decrypted.timestamp,
                detected_wire_mode: if is_geohash_dm {
                    None
                } else {
                    Some(detected_mode)
                },
            }
        }
        _ => NostrDmInboundAction::Drop(NostrDmDropReason::UnsupportedNoisePayload),
    }
}

// ---------------------------------------------------------------------------
// 3. Outbound DM & Control Planner
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundDmChannel {
    Account,
    Geohash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundDmPlan {
    RejectOversizedPlaintext,
    SuppressForStandardNip17,
    SendStandardNip17 {
        lookup_inbox_relays: bool,
        include_self_copy: bool,
    },
    SendBitChatEmbedded {
        format: EnvelopeFormat,
        use_anonymous_sender_id: bool,
        lookup_inbox_relays: bool,
    },
}

/// Plans outbound private-message encoding & relay lookup behavior for Account vs Geohash DMs.
pub fn plan_outbound_dm(
    channel: OutboundDmChannel,
    peer_wire_mode: Option<NostrPeerWireMode>,
    content: &str,
    has_favorite_mesh_recipient: bool,
) -> OutboundDmPlan {
    match channel {
        OutboundDmChannel::Geohash => OutboundDmPlan::SendBitChatEmbedded {
            format: EnvelopeFormat::LegacyV2,
            use_anonymous_sender_id: true,
            lookup_inbox_relays: false,
        },
        OutboundDmChannel::Account => match peer_wire_mode {
            Some(NostrPeerWireMode::StandardNip17Plaintext) => {
                if content.len() > MAX_STANDARD_NIP17_PLAINTEXT_BYTES {
                    OutboundDmPlan::RejectOversizedPlaintext
                } else {
                    OutboundDmPlan::SendStandardNip17 {
                        lookup_inbox_relays: true,
                        include_self_copy: true,
                    }
                }
            }
            mode => {
                let format = envelope_format_for_account_peer(mode);
                OutboundDmPlan::SendBitChatEmbedded {
                    format,
                    use_anonymous_sender_id: !has_favorite_mesh_recipient,
                    lookup_inbox_relays: format == EnvelopeFormat::Nip44V2,
                }
            }
        },
    }
}

/// Plans outbound BitChat control packets (DELIVERED ACK, READ_RECEIPT, or FAVORITED/UNFAVORITED).
/// Suppresses all BitChat controls for `StandardNip17Plaintext` account peers.
pub fn plan_outbound_control(
    channel: OutboundDmChannel,
    peer_wire_mode: Option<NostrPeerWireMode>,
    has_favorite_mesh_recipient: bool,
) -> OutboundDmPlan {
    match channel {
        OutboundDmChannel::Geohash => OutboundDmPlan::SendBitChatEmbedded {
            format: EnvelopeFormat::LegacyV2,
            use_anonymous_sender_id: true,
            lookup_inbox_relays: false,
        },
        OutboundDmChannel::Account => {
            if !allows_bitchat_controls_over_nostr(peer_wire_mode) {
                return OutboundDmPlan::SuppressForStandardNip17;
            }
            let format = envelope_format_for_account_peer(peer_wire_mode);
            OutboundDmPlan::SendBitChatEmbedded {
                format,
                use_anonymous_sender_id: !has_favorite_mesh_recipient,
                lookup_inbox_relays: format == EnvelopeFormat::Nip44V2,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embedded::encode_pm_for_nostr_no_recipient;
    use crate::keys::generate_keypair;
    use crate::protocol::{
        create_nip17_private_message_with_self_copy, create_private_message,
        ANDROID_NIP17_MAX_PAST_SECONDS,
    };

    #[test]
    fn verify_before_dedup_never_poisons_on_forged_or_wrong_recipient() {
        let alice = generate_keypair().unwrap();
        let bob = generate_keypair().unwrap();
        let eve = generate_keypair().unwrap();
        let now = 1_700_000_000i64;

        let payload =
            encode_pm_for_nostr_no_recipient("hello", "msg-1", (now as u64) * 1000, false).unwrap();
        let valid_wrap = create_private_message(
            &payload,
            &bob.public_key_hex,
            &alice.private_key_hex,
            EnvelopeFormat::Nip44V2,
            now,
        )
        .unwrap();

        let mut dedup = NostrEventDeduplicator::new(64);

        // Wrong recipient must NOT record into dedup.
        assert_eq!(
            preflight_and_decrypt_dm_gift_wrap(
                &valid_wrap,
                &eve.private_key_hex,
                &eve.public_key_hex,
                &mut dedup,
                now,
                DM_SUBSCRIBE_LOOKBACK_SECS,
            ),
            Err(NostrDmDropReason::WrongRecipient)
        );
        assert!(!dedup.contains(&valid_wrap.id));

        // Forged signature with identical event ID must NOT poison dedup.
        let mut forged = valid_wrap.clone();
        forged.sig = Some("00".repeat(64));
        assert_eq!(
            preflight_and_decrypt_dm_gift_wrap(
                &forged,
                &bob.private_key_hex,
                &bob.public_key_hex,
                &mut dedup,
                now,
                DM_SUBSCRIBE_LOOKBACK_SECS,
            ),
            Err(NostrDmDropReason::InvalidOuterSignature)
        );
        assert!(!dedup.contains(&valid_wrap.id));

        // Real wrap succeeds afterward, then duplicate is dropped.
        let dec = preflight_and_decrypt_dm_gift_wrap(
            &valid_wrap,
            &bob.private_key_hex,
            &bob.public_key_hex,
            &mut dedup,
            now,
            DM_SUBSCRIBE_LOOKBACK_SECS,
        )
        .unwrap();
        assert_eq!(dec.sender_pubkey, alice.public_key_hex);
        assert_eq!(
            preflight_and_decrypt_dm_gift_wrap(
                &valid_wrap,
                &bob.private_key_hex,
                &bob.public_key_hex,
                &mut dedup,
                now,
                DM_SUBSCRIBE_LOOKBACK_SECS,
            ),
            Err(NostrDmDropReason::Duplicate)
        );
    }

    #[test]
    fn geohash_dm_rejects_plaintext_and_favorites_and_isolates_conversation_key() {
        let alice = generate_keypair().unwrap();
        let bob = generate_keypair().unwrap();
        let now = 1_700_000_000i64;

        let plain_pair = create_nip17_private_message_with_self_copy(
            "plain text",
            &bob.public_key_hex,
            &alice.private_key_hex,
            &[],
            now,
            now,
            ANDROID_NIP17_MAX_PAST_SECONDS,
        )
        .unwrap();
        let mut dedup = NostrEventDeduplicator::new(64);
        let dec = preflight_and_decrypt_dm_gift_wrap(
            &plain_pair.to_recipient,
            &bob.private_key_hex,
            &bob.public_key_hex,
            &mut dedup,
            now,
            DM_SUBSCRIBE_LOOKBACK_SECS,
        )
        .unwrap();

        // Plaintext dropped on geohash subscription, accepted on account subscription.
        let geo_ctx =
            NostrDmInboundContext::geohash(bob.public_key_hex.clone(), "u4pruy".into(), now);
        assert_eq!(
            classify_decrypted_dm(&dec, &geo_ctx),
            NostrDmInboundAction::Drop(NostrDmDropReason::GeohashRequiresBitChatEnvelope)
        );

        let acct_ctx = NostrDmInboundContext::account(bob.public_key_hex.clone(), now);
        match classify_decrypted_dm(&dec, &acct_ctx) {
            NostrDmInboundAction::StandardNip17Plaintext {
                conv_key, content, ..
            } => {
                assert_eq!(conv_key, format!("nostr_{}", &alice.public_key_hex[..16]));
                assert_eq!(content, "plain text");
            }
            other => panic!("expected StandardNip17Plaintext, got {other:?}"),
        }

        // Favorite control rejected on geohash DM.
        let fav_payload = encode_pm_for_nostr_no_recipient(
            "[FAVORITED]:npub1test",
            "fav-1",
            (now as u64) * 1000,
            false,
        )
        .unwrap();
        let fav_wrap = create_private_message(
            &fav_payload,
            &bob.public_key_hex,
            &alice.private_key_hex,
            EnvelopeFormat::LegacyV2,
            now,
        )
        .unwrap();
        let fav_dec = preflight_and_decrypt_dm_gift_wrap(
            &fav_wrap,
            &bob.private_key_hex,
            &bob.public_key_hex,
            &mut dedup,
            now,
            DM_SUBSCRIBE_LOOKBACK_SECS,
        )
        .unwrap();
        assert_eq!(
            classify_decrypted_dm(&fav_dec, &geo_ctx),
            NostrDmInboundAction::Drop(NostrDmDropReason::FavoriteForbiddenOnGeohash)
        );
    }

    #[test]
    fn self_copy_respects_bitchat_wire_hint_and_standard_rumor_clock_is_monotonic() {
        let alice = generate_keypair().unwrap();
        let bob = generate_keypair().unwrap();
        let now = 1_700_000_000i64;

        let extra_tags = vec![
            vec!["bitchat-mid".to_string(), "mid-123".to_string()],
            vec!["bitchat-wire".to_string(), "bitchatNIP44v2".to_string()],
        ];
        let pair = create_nip17_private_message_with_self_copy(
            "repeat",
            &bob.public_key_hex,
            &alice.private_key_hex,
            &extra_tags,
            now,
            now,
            ANDROID_NIP17_MAX_PAST_SECONDS,
        )
        .unwrap();
        let mut dedup = NostrEventDeduplicator::new(64);
        let dec = preflight_and_decrypt_dm_gift_wrap(
            &pair.self_copy,
            &alice.private_key_hex,
            &alice.public_key_hex,
            &mut dedup,
            now,
            DM_SUBSCRIBE_LOOKBACK_SECS,
        )
        .unwrap();
        let ctx = NostrDmInboundContext::account(alice.public_key_hex.clone(), now);
        match classify_decrypted_dm(&dec, &ctx) {
            NostrDmInboundAction::SelfCopyHistory {
                peer_pubkey_hex,
                message_id,
                record_wire_mode,
                ..
            } => {
                assert_eq!(peer_pubkey_hex, bob.public_key_hex);
                assert_eq!(message_id, "mid-123");
                assert_eq!(record_wire_mode, Some(NostrPeerWireMode::BitchatNip44V2));
            }
            other => panic!("expected SelfCopyHistory, got {other:?}"),
        }

        let mut clock = StandardRumorClock::new(2);
        let t1 = clock.next_created_at(&bob.public_key_hex, "same", 100);
        let t2 = clock.next_created_at(&bob.public_key_hex, "same", 100);
        let t3 = clock.next_created_at(&bob.public_key_hex, "same", 99);
        assert_eq!((t1, t2, t3), (100, 101, 102));
        // LRU cap evicts oldest entry.
        clock.next_created_at(&bob.public_key_hex, "msg2", 100);
        clock.next_created_at(&bob.public_key_hex, "msg3", 100);
        assert_eq!(clock.len(), 2);
    }

    #[test]
    fn outbound_planner_suppresses_controls_and_enforces_plaintext_cap() {
        assert_eq!(
            plan_outbound_control(
                OutboundDmChannel::Account,
                Some(NostrPeerWireMode::StandardNip17Plaintext),
                true,
            ),
            OutboundDmPlan::SuppressForStandardNip17
        );
        assert!(!allows_private_media_over_nostr(Some(
            NostrPeerWireMode::StandardNip17Plaintext
        )));
        assert!(!allows_reaction_over_nostr(Some(
            NostrPeerWireMode::StandardNip17Plaintext
        )));
        assert_eq!(
            plan_outbound_dm(
                OutboundDmChannel::Account,
                Some(NostrPeerWireMode::StandardNip17Plaintext),
                &"a".repeat(MAX_STANDARD_NIP17_PLAINTEXT_BYTES + 1),
                false,
            ),
            OutboundDmPlan::RejectOversizedPlaintext
        );
        assert_eq!(
            plan_outbound_dm(OutboundDmChannel::Account, None, "hi", true),
            OutboundDmPlan::SendBitChatEmbedded {
                format: EnvelopeFormat::LegacyV2,
                use_anonymous_sender_id: false,
                lookup_inbox_relays: false,
            }
        );
    }

    #[test]
    fn a_message_from_our_future_is_accepted_once_the_clock_is_corrected() {
        let alice = generate_keypair().unwrap();
        let bob = generate_keypair().unwrap();
        let now = 1_700_000_000i64;
        let wrap = create_private_message(
            "hello",
            &bob.public_key_hex,
            &alice.private_key_hex,
            EnvelopeFormat::Nip44V2,
            now,
        )
        .unwrap();
        let mut dedup = NostrEventDeduplicator::new(64);
        let mut open = |at: i64| {
            preflight_and_decrypt_dm_gift_wrap(
                &wrap,
                &bob.private_key_hex,
                &bob.public_key_hex,
                &mut dedup,
                at,
                DM_SUBSCRIBE_LOOKBACK_SECS,
            )
        };
        assert!(open(now - 30 * 86_400).is_err());
        assert!(open(now).is_ok());
        assert_eq!(open(now), Err(NostrDmDropReason::Duplicate));

        // The same goes for one that a fast clock judged too old, by its wrap or by its rumor.
        for fast_by in [400 * 86_400, 8 * 86_400] {
            let mut dedup = NostrEventDeduplicator::new(64);
            let mut open = |at: i64| {
                preflight_and_decrypt_dm_gift_wrap(
                    &wrap,
                    &bob.private_key_hex,
                    &bob.public_key_hex,
                    &mut dedup,
                    at,
                    DM_SUBSCRIBE_LOOKBACK_SECS,
                )
            };
            assert!(open(now + fast_by).is_err());
            assert!(open(now).is_ok());
        }
    }

    #[test]
    fn self_copy_recipient_must_be_hex() {
        let decrypted = DecryptedPrivateMessage {
            rumor_tags: vec![
                vec![
                    "p".into(),
                    format!("{}\u{e9}{}", "a".repeat(15), "a".repeat(47)),
                ],
                vec!["p".into(), "b".repeat(64)],
            ],
            content: String::new(),
            sender_pubkey: "c".repeat(64),
            timestamp: 1,
            format: EnvelopeFormat::Nip44V2,
            rumor_id: String::new(),
        };
        assert_eq!(
            decrypted.first_peer_recipient_pubkey(&"c".repeat(64)),
            Some("b".repeat(64))
        );
    }
}
