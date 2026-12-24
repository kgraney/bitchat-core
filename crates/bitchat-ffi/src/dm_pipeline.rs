//! UniFFI bindings for Nostr DM inbound classification, outbound routing planning,
//! `StandardRumorClock`, and canonical contact/alias resolution (`contacts.rs`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bitchat_nostr as nostr;

use crate::nostr::{
    DecryptedPrivateMessage, EnvelopeFormat, NostrEvent, NostrEventDeduplicator, NostrPeerWireMode,
};
use crate::NoisePayloadType;

// ---------------------------------------------------------------------------
// Standard Rumor Clock
// ---------------------------------------------------------------------------

#[derive(Default, uniffi::Object)]
pub struct StandardRumorClock {
    inner: Mutex<nostr::StandardRumorClock>,
}

#[uniffi::export]
impl StandardRumorClock {
    #[uniffi::constructor]
    pub fn with_defaults() -> Self {
        Self::default()
    }

    #[uniffi::constructor]
    pub fn new(capacity: u32) -> Self {
        Self {
            inner: Mutex::new(nostr::StandardRumorClock::new(capacity as usize)),
        }
    }

    pub fn next_created_at(
        &self,
        recipient_pubkey_hex: String,
        content: String,
        now_secs: i64,
    ) -> i64 {
        self.inner
            .lock()
            .unwrap()
            .next_created_at(&recipient_pubkey_hex, &content, now_secs)
    }

    pub fn len(&self) -> u32 {
        self.inner.lock().unwrap().len() as u32
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().is_empty()
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }
}

// ---------------------------------------------------------------------------
// Inbound DM Preflight & Classification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NostrDmDropReasonFfi {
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

impl From<nostr::NostrDmDropReason> for NostrDmDropReasonFfi {
    fn from(r: nostr::NostrDmDropReason) -> Self {
        match r {
            nostr::NostrDmDropReason::WrongRecipient => Self::WrongRecipient,
            nostr::NostrDmDropReason::Duplicate => Self::Duplicate,
            nostr::NostrDmDropReason::InvalidOuterSignature => Self::InvalidOuterSignature,
            nostr::NostrDmDropReason::InvalidOuterTimestamp => Self::InvalidOuterTimestamp,
            nostr::NostrDmDropReason::DecryptionFailed => Self::DecryptionFailed,
            nostr::NostrDmDropReason::ImplausibleRumorTimestamp => Self::ImplausibleRumorTimestamp,
            nostr::NostrDmDropReason::SenderBlocked => Self::SenderBlocked,
            nostr::NostrDmDropReason::GeohashSelfCopy => Self::GeohashSelfCopy,
            nostr::NostrDmDropReason::InvalidPlainNip17Content => Self::InvalidPlainNip17Content,
            nostr::NostrDmDropReason::OwnOutgoingRumorEcho => Self::OwnOutgoingRumorEcho,
            nostr::NostrDmDropReason::MissingSelfCopyRecipient => Self::MissingSelfCopyRecipient,
            nostr::NostrDmDropReason::SelfCopyPeerBlocked => Self::SelfCopyPeerBlocked,
            nostr::NostrDmDropReason::AccountGeohashCollision => Self::AccountGeohashCollision,
            nostr::NostrDmDropReason::GeohashRequiresBitChatEnvelope => {
                Self::GeohashRequiresBitChatEnvelope
            }
            nostr::NostrDmDropReason::InvalidEmbeddedPayload => Self::InvalidEmbeddedPayload,
            nostr::NostrDmDropReason::GroupForbiddenOnGeohash => Self::GroupForbiddenOnGeohash,
            nostr::NostrDmDropReason::UnsupportedPacketType => Self::UnsupportedPacketType,
            nostr::NostrDmDropReason::FavoriteForbiddenOnGeohash => {
                Self::FavoriteForbiddenOnGeohash
            }
            nostr::NostrDmDropReason::BlankPrivateMessage => Self::BlankPrivateMessage,
            nostr::NostrDmDropReason::InvalidFilePacket => Self::InvalidFilePacket,
            nostr::NostrDmDropReason::UnsupportedNoisePayload => Self::UnsupportedNoisePayload,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum NostrDmPreflightResultFfi {
    Decrypted { message: DecryptedPrivateMessage },
    Dropped { reason: NostrDmDropReasonFfi },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NostrDmInboundContextFfi {
    pub local_pubkey_hex: String,
    pub geohash: Option<String>,
    pub now_secs: i64,
    pub rumor_lookback_secs: i64,
    pub is_sender_blocked: bool,
    pub is_own_outgoing_rumor: bool,
    pub is_self_copy_peer_blocked: bool,
    pub is_self_copy_geohash_collision: bool,
    pub existing_peer_wire_mode: Option<NostrPeerWireMode>,
    pub self_copy_peer_has_favorite_noise_key: bool,
}

impl From<NostrDmInboundContextFfi> for nostr::NostrDmInboundContext {
    fn from(c: NostrDmInboundContextFfi) -> Self {
        Self {
            local_pubkey_hex: c.local_pubkey_hex,
            geohash: c.geohash,
            now_secs: c.now_secs,
            rumor_lookback_secs: c.rumor_lookback_secs,
            is_sender_blocked: c.is_sender_blocked,
            is_own_outgoing_rumor: c.is_own_outgoing_rumor,
            is_self_copy_peer_blocked: c.is_self_copy_peer_blocked,
            is_self_copy_geohash_collision: c.is_self_copy_geohash_collision,
            existing_peer_wire_mode: c.existing_peer_wire_mode.map(Into::into),
            self_copy_peer_has_favorite_noise_key: c.self_copy_peer_has_favorite_noise_key,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum NostrDmInboundActionFfi {
    Drop {
        reason: NostrDmDropReasonFfi,
    },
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

impl From<nostr::NostrDmInboundAction> for NostrDmInboundActionFfi {
    fn from(a: nostr::NostrDmInboundAction) -> Self {
        match a {
            nostr::NostrDmInboundAction::Drop(reason) => Self::Drop {
                reason: reason.into(),
            },
            nostr::NostrDmInboundAction::SelfCopyHistory {
                peer_pubkey_hex,
                peer_conv_key,
                message_id,
                content,
                rumor_timestamp_secs,
                record_wire_mode,
            } => Self::SelfCopyHistory {
                peer_pubkey_hex,
                peer_conv_key,
                message_id,
                content,
                rumor_timestamp_secs,
                record_wire_mode: record_wire_mode.map(Into::into),
            },
            nostr::NostrDmInboundAction::StandardNip17Plaintext {
                sender_pubkey_hex,
                conv_key,
                message_id,
                content,
                rumor_timestamp_secs,
                recent_for_notification,
            } => Self::StandardNip17Plaintext {
                sender_pubkey_hex,
                conv_key,
                message_id,
                content,
                rumor_timestamp_secs,
                recent_for_notification,
            },
            nostr::NostrDmInboundAction::GroupMessage {
                sender_pubkey_hex,
                payload,
                detected_wire_mode,
                rumor_timestamp_secs,
            } => Self::GroupMessage {
                sender_pubkey_hex,
                payload,
                detected_wire_mode: detected_wire_mode.into(),
                rumor_timestamp_secs,
            },
            nostr::NostrDmInboundAction::GroupState {
                sender_pubkey_hex,
                payload_type,
                data,
                detected_wire_mode,
                rumor_timestamp_secs,
            } => Self::GroupState {
                sender_pubkey_hex,
                payload_type: payload_type.into(),
                data,
                detected_wire_mode: detected_wire_mode.into(),
                rumor_timestamp_secs,
            },
            nostr::NostrDmInboundAction::PrivateMessage {
                sender_pubkey_hex,
                conv_key,
                is_geohash_dm,
                geohash,
                message_id,
                content,
                rumor_timestamp_secs,
                detected_wire_mode,
                should_emit_ack,
                recent_for_notification,
            } => Self::PrivateMessage {
                sender_pubkey_hex,
                conv_key,
                is_geohash_dm,
                geohash,
                message_id,
                content,
                rumor_timestamp_secs,
                detected_wire_mode: detected_wire_mode.map(Into::into),
                should_emit_ack,
                recent_for_notification,
            },
            nostr::NostrDmInboundAction::FavoriteControl {
                sender_pubkey_hex,
                conv_key,
                content,
                rumor_timestamp_secs,
                detected_wire_mode,
                recent_for_notification,
            } => Self::FavoriteControl {
                sender_pubkey_hex,
                conv_key,
                content,
                rumor_timestamp_secs,
                detected_wire_mode: detected_wire_mode.into(),
                recent_for_notification,
            },
            nostr::NostrDmInboundAction::DeliveryAck {
                sender_pubkey_hex,
                conv_key,
                is_geohash_dm,
                message_id,
                detected_wire_mode,
            } => Self::DeliveryAck {
                sender_pubkey_hex,
                conv_key,
                is_geohash_dm,
                message_id,
                detected_wire_mode: detected_wire_mode.map(Into::into),
            },
            nostr::NostrDmInboundAction::ReadReceipt {
                sender_pubkey_hex,
                conv_key,
                is_geohash_dm,
                message_id,
                detected_wire_mode,
            } => Self::ReadReceipt {
                sender_pubkey_hex,
                conv_key,
                is_geohash_dm,
                message_id,
                detected_wire_mode: detected_wire_mode.map(Into::into),
            },
            nostr::NostrDmInboundAction::FileTransfer {
                sender_pubkey_hex,
                conv_key,
                is_geohash_dm,
                geohash,
                file_name,
                file_size,
                mime_type,
                content,
                rumor_timestamp_secs,
                detected_wire_mode,
            } => Self::FileTransfer {
                sender_pubkey_hex,
                conv_key,
                is_geohash_dm,
                geohash,
                file_name,
                file_size,
                mime_type,
                content,
                rumor_timestamp_secs,
                detected_wire_mode: detected_wire_mode.map(Into::into),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OutboundDmChannelFfi {
    Account,
    Geohash,
}

impl From<OutboundDmChannelFfi> for nostr::OutboundDmChannel {
    fn from(c: OutboundDmChannelFfi) -> Self {
        match c {
            OutboundDmChannelFfi::Account => Self::Account,
            OutboundDmChannelFfi::Geohash => Self::Geohash,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum OutboundDmPlanFfi {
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

impl From<nostr::OutboundDmPlan> for OutboundDmPlanFfi {
    fn from(p: nostr::OutboundDmPlan) -> Self {
        match p {
            nostr::OutboundDmPlan::RejectOversizedPlaintext => Self::RejectOversizedPlaintext,
            nostr::OutboundDmPlan::SuppressForStandardNip17 => Self::SuppressForStandardNip17,
            nostr::OutboundDmPlan::SendStandardNip17 {
                lookup_inbox_relays,
                include_self_copy,
            } => Self::SendStandardNip17 {
                lookup_inbox_relays,
                include_self_copy,
            },
            nostr::OutboundDmPlan::SendBitChatEmbedded {
                format,
                use_anonymous_sender_id,
                lookup_inbox_relays,
            } => Self::SendBitChatEmbedded {
                format: format.into(),
                use_anonymous_sender_id,
                lookup_inbox_relays,
            },
        }
    }
}

#[uniffi::export]
pub fn nostr_dm_is_acceptable_plain_nip17_content(content: String) -> bool {
    nostr::is_acceptable_plain_nip17_content(&content)
}

#[uniffi::export]
pub fn nostr_dm_derive_standard_message_id(
    rumor_id: Option<String>,
    sender_pubkey_hex: String,
    rumor_timestamp_secs: i64,
    content: String,
) -> String {
    nostr::derive_standard_nip17_message_id(
        rumor_id.as_deref(),
        &sender_pubkey_hex,
        rumor_timestamp_secs,
        &content,
    )
}

#[uniffi::export]
pub fn nostr_dm_short_npub(pubkey_hex: String) -> Option<String> {
    nostr::short_npub(&pubkey_hex)
}

#[uniffi::export]
pub fn nostr_dm_allows_private_media(mode: Option<NostrPeerWireMode>) -> bool {
    nostr::allows_private_media_over_nostr(mode.map(Into::into))
}

#[uniffi::export]
pub fn nostr_dm_allows_reaction(mode: Option<NostrPeerWireMode>) -> bool {
    nostr::allows_reaction_over_nostr(mode.map(Into::into))
}

#[uniffi::export]
pub fn nostr_dm_allows_bitchat_controls(mode: Option<NostrPeerWireMode>) -> bool {
    nostr::allows_bitchat_controls_over_nostr(mode.map(Into::into))
}

#[uniffi::export]
pub fn nostr_dm_envelope_format_for_account_peer(
    mode: Option<NostrPeerWireMode>,
) -> EnvelopeFormat {
    nostr::envelope_format_for_account_peer(mode.map(Into::into)).into()
}

#[uniffi::export]
pub fn nostr_dm_is_recent_for_notification(rumor_timestamp_secs: i64, now_secs: i64) -> bool {
    nostr::is_dm_recent_for_notification(rumor_timestamp_secs, now_secs)
}

#[uniffi::export]
pub fn nostr_dm_is_plausible_rumor_timestamp(
    rumor_timestamp_secs: i64,
    now_secs: i64,
    lookback_secs: i64,
) -> bool {
    nostr::is_plausible_rumor_timestamp_with_lookback(rumor_timestamp_secs, now_secs, lookback_secs)
}

#[uniffi::export]
pub fn nostr_dm_preflight_and_decrypt(
    gift_wrap: NostrEvent,
    recipient_private_key_hex: String,
    recipient_pubkey_hex: String,
    dedup: Arc<NostrEventDeduplicator>,
    now_secs: i64,
    rumor_lookback_secs: i64,
) -> NostrDmPreflightResultFfi {
    let core_wrap: nostr::NostrEvent = gift_wrap.into();
    let mut guard = dedup.inner.lock().unwrap();
    match nostr::preflight_and_decrypt_dm_gift_wrap(
        &core_wrap,
        &recipient_private_key_hex,
        &recipient_pubkey_hex,
        &mut guard,
        now_secs,
        rumor_lookback_secs,
    ) {
        Ok(msg) => NostrDmPreflightResultFfi::Decrypted {
            message: msg.into(),
        },
        Err(reason) => NostrDmPreflightResultFfi::Dropped {
            reason: reason.into(),
        },
    }
}

#[uniffi::export]
pub fn nostr_dm_classify_decrypted(
    decrypted: DecryptedPrivateMessage,
    ctx: NostrDmInboundContextFfi,
) -> NostrDmInboundActionFfi {
    let core_dec: nostr::DecryptedPrivateMessage = decrypted.into();
    let core_ctx: nostr::NostrDmInboundContext = ctx.into();
    nostr::classify_decrypted_dm(&core_dec, &core_ctx).into()
}

#[uniffi::export]
pub fn nostr_dm_plan_outbound_dm(
    channel: OutboundDmChannelFfi,
    peer_wire_mode: Option<NostrPeerWireMode>,
    content: String,
    has_favorite_mesh_recipient: bool,
) -> OutboundDmPlanFfi {
    nostr::plan_outbound_dm(
        channel.into(),
        peer_wire_mode.map(Into::into),
        &content,
        has_favorite_mesh_recipient,
    )
    .into()
}

#[uniffi::export]
pub fn nostr_dm_plan_outbound_control(
    channel: OutboundDmChannelFfi,
    peer_wire_mode: Option<NostrPeerWireMode>,
    has_favorite_mesh_recipient: bool,
) -> OutboundDmPlanFfi {
    nostr::plan_outbound_control(
        channel.into(),
        peer_wire_mode.map(Into::into),
        has_favorite_mesh_recipient,
    )
    .into()
}

// ---------------------------------------------------------------------------
// Canonical Contact & Alias Folding + Arrival Ordering (`contacts.rs`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ContactFavoriteBindingFfi {
    pub peer_noise_public_key: Vec<u8>,
    pub peer_nostr_public_key: Option<String>,
    pub peer_nickname: Option<String>,
    pub is_favorite: bool,
    pub they_favorited_us: bool,
}

impl From<ContactFavoriteBindingFfi> for nostr::ContactFavoriteBinding {
    fn from(f: ContactFavoriteBindingFfi) -> Self {
        Self {
            peer_noise_public_key: f.peer_noise_public_key,
            peer_nostr_public_key: f.peer_nostr_public_key,
            peer_nickname: f.peer_nickname,
            is_favorite: f.is_favorite,
            they_favorited_us: f.they_favorited_us,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ContactLivePeerFfi {
    pub peer_id: String,
    pub noise_public_key: Option<Vec<u8>>,
    pub nickname: Option<String>,
    pub is_connected: bool,
}

impl From<ContactLivePeerFfi> for nostr::ContactLivePeer {
    fn from(p: ContactLivePeerFfi) -> Self {
        Self {
            peer_id: p.peer_id,
            noise_public_key: p.noise_public_key,
            nickname: p.nickname,
            is_connected: p.is_connected,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ContactResolutionSnapshotFfi {
    pub favorites: Vec<ContactFavoriteBindingFfi>,
    pub live_peers: Vec<ContactLivePeerFfi>,
    pub cached_noise_keys_by_peer_id: HashMap<String, Vec<u8>>,
    pub account_dm_pubkeys_by_alias: HashMap<String, String>,
    pub geohash_pubkeys_by_alias: HashMap<String, String>,
    pub cached_fingerprint_nicknames: HashMap<String, String>,
}

impl From<ContactResolutionSnapshotFfi> for nostr::ContactResolutionSnapshot {
    fn from(s: ContactResolutionSnapshotFfi) -> Self {
        Self {
            favorites: s.favorites.into_iter().map(Into::into).collect(),
            live_peers: s.live_peers.into_iter().map(Into::into).collect(),
            cached_noise_keys_by_peer_id: s.cached_noise_keys_by_peer_id,
            account_dm_pubkeys_by_alias: s.account_dm_pubkeys_by_alias,
            geohash_pubkeys_by_alias: s.geohash_pubkeys_by_alias,
            cached_fingerprint_nicknames: s.cached_fingerprint_nicknames,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ResolvedContactFfi {
    pub conversation_id: String,
    pub fingerprint: Option<String>,
    pub noise_public_key: Option<Vec<u8>>,
    pub live_mesh_peer_id: Option<String>,
    pub nostr_pubkey_hex: Option<String>,
    pub display_name: Option<String>,
    pub is_favorite: bool,
    pub they_favorited_us: bool,
    pub aliases: Vec<String>,
}

impl From<nostr::ResolvedContact> for ResolvedContactFfi {
    fn from(c: nostr::ResolvedContact) -> Self {
        Self {
            conversation_id: c.conversation_id,
            fingerprint: c.fingerprint,
            noise_public_key: c.noise_public_key,
            live_mesh_peer_id: c.live_mesh_peer_id,
            nostr_pubkey_hex: c.nostr_pubkey_hex,
            display_name: c.display_name,
            is_favorite: c.is_favorite,
            they_favorited_us: c.they_favorited_us,
            aliases: c.aliases,
        }
    }
}

#[uniffi::export]
pub fn contact_is_mesh_peer_id(value: String) -> bool {
    nostr::is_mesh_peer_id(&value)
}

#[uniffi::export]
pub fn contact_is_noise_key_hex(value: String) -> bool {
    nostr::is_noise_key_hex(&value)
}

#[uniffi::export]
pub fn contact_is_nostr_alias(value: String) -> bool {
    nostr::is_nostr_alias(&value)
}

#[uniffi::export]
pub fn contact_conversation_id_for_noise_key(noise_public_key: Vec<u8>) -> Option<String> {
    nostr::contact_conversation_id_for_noise_key(&noise_public_key)
}

#[uniffi::export]
pub fn contact_conversation_id_for_fingerprint(fingerprint: String) -> Option<String> {
    nostr::contact_conversation_id_for_fingerprint(&fingerprint)
}

#[uniffi::export]
pub fn contact_is_conversation_id(value: String) -> bool {
    nostr::is_contact_conversation_id(&value)
}

#[uniffi::export]
pub fn contact_fingerprint_from_conversation_id(value: String) -> Option<String> {
    nostr::fingerprint_from_contact_conversation_id(&value)
}

#[uniffi::export]
pub fn contact_peer_id_for_noise_key_hex(noise_key_hex: String) -> Option<String> {
    nostr::peer_id_for_noise_key_hex(&noise_key_hex)
}

#[uniffi::export]
pub fn contact_nostr_pubkey_hex_strict(value: String) -> Option<String> {
    nostr::nostr_pubkey_hex_strict(&value)
}

#[uniffi::export]
pub fn contact_npub_from_hex(pubkey_hex: String) -> Option<String> {
    nostr::npub_from_hex(&pubkey_hex)
}

#[uniffi::export]
pub fn contact_nostr_alias_for_pubkey(value: String) -> Option<String> {
    nostr::nostr_alias_for_pubkey(&value)
}

#[uniffi::export]
pub fn contact_resolve_display_name(
    live_nickname: Option<String>,
    favorite_nickname: Option<String>,
    cached_fingerprint_nickname: Option<String>,
) -> Option<String> {
    nostr::resolve_contact_display_name(
        live_nickname.as_deref(),
        favorite_nickname.as_deref(),
        cached_fingerprint_nickname.as_deref(),
    )
}

#[uniffi::export]
pub fn contact_resolve(raw: String, snapshot: ContactResolutionSnapshotFfi) -> ResolvedContactFfi {
    let core_snap: nostr::ContactResolutionSnapshot = snapshot.into();
    nostr::resolve_contact(&raw, &core_snap).into()
}

#[uniffi::export]
pub fn contact_canonical_conversation_id(
    raw: String,
    snapshot: ContactResolutionSnapshotFfi,
) -> String {
    let core_snap: nostr::ContactResolutionSnapshot = snapshot.into();
    nostr::canonical_conversation_id(&raw, &core_snap)
}

#[uniffi::export]
pub fn contact_order_private_message_ids_by_arrival(
    message_ids: Vec<String>,
    sequences: HashMap<String, u64>,
) -> Vec<String> {
    nostr::order_private_message_ids_by_arrival(&message_ids, &sequences)
}
