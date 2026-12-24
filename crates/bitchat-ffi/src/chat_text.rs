//! UniFFI bindings for Live Voice reassembly, Nickname disambiguation, Rich-Text/URL
//! tokenization, Reaction aggregation & Quoted-Reply resolution, and Mid-String Composer
//! suggestions.

use std::collections::HashSet;
use std::sync::Mutex;

use bitchat_protocol as protocol;

// ---------------------------------------------------------------------------
// 1. Live Voice Inbound Burst Reassembler & Filename Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum LiveVoiceScopeFfi {
    DirectMessage,
    PublicMesh,
    Group { conversation_id: String },
}

impl From<LiveVoiceScopeFfi> for protocol::LiveVoiceScope {
    fn from(s: LiveVoiceScopeFfi) -> Self {
        match s {
            LiveVoiceScopeFfi::DirectMessage => Self::DirectMessage,
            LiveVoiceScopeFfi::PublicMesh => Self::PublicMesh,
            LiveVoiceScopeFfi::Group { conversation_id } => Self::Group { conversation_id },
        }
    }
}

impl From<protocol::LiveVoiceScope> for LiveVoiceScopeFfi {
    fn from(s: protocol::LiveVoiceScope) -> Self {
        match s {
            protocol::LiveVoiceScope::DirectMessage => Self::DirectMessage,
            protocol::LiveVoiceScope::PublicMesh => Self::PublicMesh,
            protocol::LiveVoiceScope::Group { conversation_id } => Self::Group { conversation_id },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LiveVoiceKeyFfi {
    pub peer_id: String,
    pub scope: LiveVoiceScopeFfi,
    pub burst_id: String,
}

impl From<protocol::LiveVoiceKey> for LiveVoiceKeyFfi {
    fn from(k: protocol::LiveVoiceKey) -> Self {
        Self {
            peer_id: k.peer_id,
            scope: k.scope.into(),
            burst_id: k.burst_id,
        }
    }
}

impl From<LiveVoiceKeyFfi> for protocol::LiveVoiceKey {
    fn from(k: LiveVoiceKeyFfi) -> Self {
        Self {
            peer_id: k.peer_id,
            scope: k.scope.into(),
            burst_id: k.burst_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LiveVoiceActiveTalkerFfi {
    pub key: LiveVoiceKeyFfi,
    pub nickname: String,
    pub message_id: String,
}

impl From<protocol::LiveVoiceActiveTalker> for LiveVoiceActiveTalkerFfi {
    fn from(t: protocol::LiveVoiceActiveTalker) -> Self {
        Self {
            key: t.key.into(),
            nickname: t.nickname,
            message_id: t.message_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LiveVoiceFinishedSummaryFfi {
    pub key: LiveVoiceKeyFfi,
    pub message_id: String,
    pub nickname: String,
    pub started_timestamp_ms: u64,
    pub data_packets: u32,
    pub frames: u32,
    pub bytes: u32,
    pub expected_packets: Option<u16>,
    pub missing_packets: u32,
    pub is_complete: bool,
    pub had_existing_group_note: bool,
}

impl From<protocol::LiveVoiceFinishedSummary> for LiveVoiceFinishedSummaryFfi {
    fn from(s: protocol::LiveVoiceFinishedSummary) -> Self {
        Self {
            key: s.key.into(),
            message_id: s.message_id,
            nickname: s.nickname,
            started_timestamp_ms: s.started_timestamp_ms,
            data_packets: s.data_packets,
            frames: s.frames,
            bytes: s.bytes,
            expected_packets: s.expected_packets,
            missing_packets: s.missing_packets,
            is_complete: s.is_complete,
            had_existing_group_note: s.had_existing_group_note,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum LiveVoiceActionFfi {
    Started {
        key: LiveVoiceKeyFfi,
        message_id: String,
        nickname: String,
        timestamp_ms: u64,
        had_existing_group_note: bool,
    },
    DeliverFrames {
        key: LiveVoiceKeyFfi,
        message_id: String,
        frames: Vec<Vec<u8>>,
    },
    Finished {
        summary: LiveVoiceFinishedSummaryFfi,
    },
    RemovedEmpty {
        key: LiveVoiceKeyFfi,
        message_id: String,
        had_existing_group_note: bool,
    },
    Canceled {
        key: LiveVoiceKeyFfi,
        message_id: String,
    },
}

impl From<protocol::LiveVoiceAction> for LiveVoiceActionFfi {
    fn from(a: protocol::LiveVoiceAction) -> Self {
        match a {
            protocol::LiveVoiceAction::Started {
                key,
                message_id,
                nickname,
                timestamp_ms,
                had_existing_group_note,
            } => Self::Started {
                key: key.into(),
                message_id,
                nickname,
                timestamp_ms,
                had_existing_group_note,
            },
            protocol::LiveVoiceAction::DeliverFrames {
                key,
                message_id,
                frames,
            } => Self::DeliverFrames {
                key: key.into(),
                message_id,
                frames,
            },
            protocol::LiveVoiceAction::Finished(summary) => Self::Finished {
                summary: summary.into(),
            },
            protocol::LiveVoiceAction::RemovedEmpty {
                key,
                message_id,
                had_existing_group_note,
            } => Self::RemovedEmpty {
                key: key.into(),
                message_id,
                had_existing_group_note,
            },
            protocol::LiveVoiceAction::Canceled { key, message_id } => Self::Canceled {
                key: key.into(),
                message_id,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LiveVoiceIngestResultFfi {
    pub accepted: bool,
    pub actions: Vec<LiveVoiceActionFfi>,
    pub next_deadline_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LiveVoiceTickResultFfi {
    pub actions: Vec<LiveVoiceActionFfi>,
    pub next_deadline_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum LiveVoiceNoteAbsorptionFfi {
    NotMatched,
    AttachedToActiveGroupStream {
        key: LiveVoiceKeyFfi,
        live_message_id: String,
        timestamp_ms: u64,
    },
    AbsorbedFinished {
        key: LiveVoiceKeyFfi,
        finished_message_id: String,
        nickname: String,
        timestamp_ms: u64,
        is_complete: bool,
        extra_actions: Vec<LiveVoiceActionFfi>,
    },
}

impl From<protocol::LiveVoiceNoteAbsorption> for LiveVoiceNoteAbsorptionFfi {
    fn from(a: protocol::LiveVoiceNoteAbsorption) -> Self {
        match a {
            protocol::LiveVoiceNoteAbsorption::NotMatched => Self::NotMatched,
            protocol::LiveVoiceNoteAbsorption::AttachedToActiveGroupStream {
                key,
                live_message_id,
                timestamp_ms,
            } => Self::AttachedToActiveGroupStream {
                key: key.into(),
                live_message_id,
                timestamp_ms,
            },
            protocol::LiveVoiceNoteAbsorption::AbsorbedFinished {
                key,
                finished_message_id,
                nickname,
                timestamp_ms,
                is_complete,
                extra_actions,
            } => Self::AbsorbedFinished {
                key: key.into(),
                finished_message_id,
                nickname,
                timestamp_ms,
                is_complete,
                extra_actions: extra_actions.into_iter().map(Into::into).collect(),
            },
        }
    }
}

#[uniffi::export]
pub fn live_voice_burst_id_from_filename(name: String) -> Option<String> {
    protocol::burst_id_from_voice_filename(&name)
}

#[uniffi::export]
pub fn live_voice_rate_within_quota(received_bytes: u32, started_at_ms: u64, now_ms: u64) -> bool {
    protocol::live_voice_rate_within_quota(received_bytes as usize, started_at_ms, now_ms)
}

#[uniffi::export]
pub fn live_voice_public_frame_fresh(packet_timestamp_ms: u64, now_ms: u64) -> bool {
    protocol::live_voice_public_frame_fresh(packet_timestamp_ms, now_ms)
}

#[derive(Default, uniffi::Object)]
pub struct LiveVoiceReassembler {
    inner: Mutex<protocol::LiveVoiceReassembler>,
}

#[uniffi::export]
impl LiveVoiceReassembler {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_talkers(&self) -> Vec<LiveVoiceActiveTalkerFfi> {
        self.inner
            .lock()
            .unwrap()
            .active_talkers()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn active_count(&self) -> u32 {
        self.inner.lock().unwrap().active_count() as u32
    }

    pub fn finished_count(&self) -> u32 {
        self.inner.lock().unwrap().finished_count() as u32
    }

    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.inner.lock().unwrap().next_deadline_ms()
    }

    pub fn update_active_message_id(&self, key: LiveVoiceKeyFfi, new_message_id: String) -> bool {
        let core_key: protocol::LiveVoiceKey = key.into();
        self.inner
            .lock()
            .unwrap()
            .update_active_message_id(&core_key, new_message_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ingest_packet(
        &self,
        peer_id: String,
        nickname: String,
        scope: LiveVoiceScopeFfi,
        payload: Vec<u8>,
        packet_timestamp_ms: u64,
        fallback_message_id: String,
        existing_group_note_message_id: Option<String>,
        enforce_public_freshness: bool,
        now_ms: u64,
    ) -> LiveVoiceIngestResultFfi {
        let res = self.inner.lock().unwrap().ingest_packet(
            &peer_id,
            &nickname,
            scope.into(),
            &payload,
            packet_timestamp_ms,
            &fallback_message_id,
            existing_group_note_message_id.as_deref(),
            enforce_public_freshness,
            now_ms,
        );
        LiveVoiceIngestResultFfi {
            accepted: res.accepted,
            actions: res.actions.into_iter().map(Into::into).collect(),
            next_deadline_ms: res.next_deadline_ms,
        }
    }

    pub fn tick(&self, now_ms: u64) -> LiveVoiceTickResultFfi {
        let res = self.inner.lock().unwrap().tick(now_ms);
        LiveVoiceTickResultFfi {
            actions: res.actions.into_iter().map(Into::into).collect(),
            next_deadline_ms: res.next_deadline_ms,
        }
    }

    pub fn finalize_key(&self, key: LiveVoiceKeyFfi, now_ms: u64) -> Vec<LiveVoiceActionFfi> {
        let core_key: protocol::LiveVoiceKey = key.into();
        self.inner
            .lock()
            .unwrap()
            .finalize_key(&core_key, now_ms)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn absorb_note(
        &self,
        peer_id: String,
        scope: LiveVoiceScopeFfi,
        file_name: String,
        now_ms: u64,
    ) -> LiveVoiceNoteAbsorptionFfi {
        self.inner
            .lock()
            .unwrap()
            .absorb_note(&peer_id, scope.into(), &file_name, now_ms)
            .into()
    }

    pub fn discard_group(&self, conversation_id: String) -> Vec<LiveVoiceActionFfi> {
        self.inner
            .lock()
            .unwrap()
            .discard_group(&conversation_id)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn reset(&self) -> Vec<LiveVoiceActionFfi> {
        self.inner
            .lock()
            .unwrap()
            .reset()
            .into_iter()
            .map(Into::into)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// 2. Nickname Normalization, Disambiguation & Member Selectors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NicknameSuffixModeFfi {
    MeshPrefix4,
    GeohashSuffix4,
}

impl From<NicknameSuffixModeFfi> for protocol::NicknameSuffixMode {
    fn from(m: NicknameSuffixModeFfi) -> Self {
        match m {
            NicknameSuffixModeFfi::MeshPrefix4 => Self::MeshPrefix4,
            NicknameSuffixModeFfi::GeohashSuffix4 => Self::GeohashSuffix4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum NicknameResolutionFfi {
    Unique { id: String },
    None,
    Ambiguous,
}

impl From<protocol::NicknameResolution> for NicknameResolutionFfi {
    fn from(r: protocol::NicknameResolution) -> Self {
        match r {
            protocol::NicknameResolution::Unique(id) => Self::Unique { id },
            protocol::NicknameResolution::None => Self::None,
            protocol::NicknameResolution::Ambiguous => Self::Ambiguous,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NamedPeerEntryFfi {
    pub id: String,
    pub nickname: String,
}

impl From<NamedPeerEntryFfi> for protocol::NamedPeerEntry {
    fn from(e: NamedPeerEntryFfi) -> Self {
        Self {
            id: e.id,
            nickname: e.nickname,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MemberSelectorFfi {
    pub base_name: String,
    pub hex_suffix: Option<String>,
}

impl From<protocol::MemberSelector> for MemberSelectorFfi {
    fn from(s: protocol::MemberSelector) -> Self {
        Self {
            base_name: s.base_name,
            hex_suffix: s.hex_suffix,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MemberCandidateFfi {
    pub id: String,
    pub nickname: String,
    pub fingerprint_hex: String,
}

impl From<MemberCandidateFfi> for protocol::MemberCandidate {
    fn from(c: MemberCandidateFfi) -> Self {
        Self {
            id: c.id,
            nickname: c.nickname,
            fingerprint_hex: c.fingerprint_hex,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum MemberSelectionResultFfi {
    Unique { id: String },
    None,
    Ambiguous { disambiguators: Vec<String> },
}

impl From<protocol::MemberSelectionResult> for MemberSelectionResultFfi {
    fn from(r: protocol::MemberSelectionResult) -> Self {
        match r {
            protocol::MemberSelectionResult::Unique(id) => Self::Unique { id },
            protocol::MemberSelectionResult::None => Self::None,
            protocol::MemberSelectionResult::Ambiguous { disambiguators } => {
                Self::Ambiguous { disambiguators }
            }
        }
    }
}

#[uniffi::export]
pub fn nickname_clean_peer(raw: Option<String>) -> Option<String> {
    protocol::clean_peer_nickname(raw.as_deref())
}

#[uniffi::export]
pub fn nickname_or_anonymous(raw: Option<String>, peer_id: String) -> String {
    protocol::peer_nickname_or_anonymous(raw.as_deref(), &peer_id)
}

#[uniffi::export]
pub fn nickname_canonical(name: String) -> String {
    protocol::canonical_nickname(&name)
}

#[uniffi::export]
pub fn nickname_canonical_base(name: String) -> String {
    protocol::canonical_nickname_base(&name)
}

#[uniffi::export]
pub fn nickname_duplicate_base_names(display_names: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = protocol::duplicate_base_names(&display_names)
        .into_iter()
        .collect();
    bitchat_wire::compact_sort_unstable_by(&mut out, String::cmp);
    out
}

#[uniffi::export]
pub fn nickname_identity_suffix_4(peer_id: String, mode: NicknameSuffixModeFfi) -> String {
    protocol::identity_suffix_4(&peer_id, mode.into())
}

#[uniffi::export]
pub fn nickname_disambiguated_display_name(
    peer_id: String,
    raw_nickname: String,
    duplicate_bases: Vec<String>,
    mode: NicknameSuffixModeFfi,
) -> String {
    let set: HashSet<String> = duplicate_bases.into_iter().collect();
    protocol::disambiguated_display_name(&peer_id, &raw_nickname, &set, mode.into())
}

#[uniffi::export]
pub fn nickname_resolve_peer_id(
    query: String,
    peers: Vec<NamedPeerEntryFfi>,
    mode: NicknameSuffixModeFfi,
) -> NicknameResolutionFfi {
    let core_peers: Vec<protocol::NamedPeerEntry> = peers.into_iter().map(Into::into).collect();
    protocol::resolve_peer_id_for_nickname(&query, &core_peers, mode.into()).into()
}

#[uniffi::export]
pub fn nickname_parse_member_selector(raw: String) -> Option<MemberSelectorFfi> {
    protocol::parse_member_selector(&raw).map(Into::into)
}

#[uniffi::export]
pub fn nickname_resolve_member_selector(
    raw_query: String,
    members: Vec<MemberCandidateFfi>,
) -> MemberSelectionResultFfi {
    let core_members: Vec<protocol::MemberCandidate> =
        members.into_iter().map(Into::into).collect();
    protocol::resolve_member_selector(&raw_query, &core_members).into()
}

#[uniffi::export]
pub fn nickname_find_geohash_pubkey_for_block(
    query: String,
    participants: Vec<NamedPeerEntryFfi>,
) -> NicknameResolutionFfi {
    let core_participants: Vec<protocol::NamedPeerEntry> =
        participants.into_iter().map(Into::into).collect();
    protocol::find_geohash_pubkey_for_block(&query, &core_participants).into()
}

#[uniffi::export]
pub fn nickname_find_pubkey_by_short_id(
    short_id: String,
    participants: Vec<NamedPeerEntryFfi>,
) -> NicknameResolutionFfi {
    let core_participants: Vec<protocol::NamedPeerEntry> =
        participants.into_iter().map(Into::into).collect();
    protocol::find_pubkey_by_short_id(&short_id, &core_participants).into()
}

#[uniffi::export]
pub fn nickname_truncate_utf8_bytes(name: String, max_bytes: u32) -> String {
    protocol::truncate_nickname_utf8_bytes(&name, max_bytes as usize)
}

#[uniffi::export]
pub fn nickname_truncate_utf16_units(name: String, max_units: u32) -> String {
    protocol::truncate_nickname_utf16_units(&name, max_units as usize)
}

// ---------------------------------------------------------------------------
// 3. Rich-Text Tokenizer, Safe URL Detector & Channel Attention Classifier
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum RichTextTokenKindFfi {
    Mention {
        base: String,
        suffix: Option<String>,
    },
    Geohash {
        geohash: String,
    },
    Hashtag {
        tag: String,
    },
    Url {
        display_text: String,
        open_url: String,
    },
}

impl From<protocol::RichTextTokenKind> for RichTextTokenKindFfi {
    fn from(k: protocol::RichTextTokenKind) -> Self {
        match k {
            protocol::RichTextTokenKind::Mention { base, suffix } => Self::Mention { base, suffix },
            protocol::RichTextTokenKind::Geohash { geohash } => Self::Geohash { geohash },
            protocol::RichTextTokenKind::Hashtag { tag } => Self::Hashtag { tag },
            protocol::RichTextTokenKind::Url {
                display_text,
                open_url,
            } => Self::Url {
                display_text,
                open_url,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RichTextTokenFfi {
    pub kind: RichTextTokenKindFfi,
    pub start_utf16: u32,
    pub end_utf16: u32,
    pub raw: String,
    pub normalized: String,
}

impl From<protocol::RichTextToken> for RichTextTokenFfi {
    fn from(t: protocol::RichTextToken) -> Self {
        Self {
            kind: t.kind.into(),
            start_utf16: t.start_utf16,
            end_utf16: t.end_utf16,
            raw: t.raw,
            normalized: t.normalized,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ChannelAttentionFfi {
    None,
    Mention,
    Reply,
}

impl From<protocol::ChannelAttention> for ChannelAttentionFfi {
    fn from(a: protocol::ChannelAttention) -> Self {
        match a {
            protocol::ChannelAttention::None => Self::None,
            protocol::ChannelAttention::Mention => Self::Mention,
            protocol::ChannelAttention::Reply => Self::Reply,
        }
    }
}

#[uniffi::export]
pub fn rich_text_tokenize(text: String) -> Vec<RichTextTokenFfi> {
    protocol::tokenize_rich_text(&text)
        .into_iter()
        .map(Into::into)
        .collect()
}

#[uniffi::export]
pub fn rich_text_extract_safe_urls(text: String) -> Vec<RichTextTokenFfi> {
    protocol::extract_safe_urls(&text)
        .into_iter()
        .map(Into::into)
        .collect()
}

#[uniffi::export]
pub fn rich_text_find_standalone_geohashes(text: String) -> Vec<RichTextTokenFfi> {
    protocol::find_standalone_geohashes(&text)
        .into_iter()
        .map(Into::into)
        .collect()
}

#[uniffi::export]
pub fn rich_text_classify_channel_attention(
    content: String,
    my_nickname: String,
    my_pubkey_suffix: Option<String>,
) -> ChannelAttentionFfi {
    protocol::classify_channel_attention(&content, &my_nickname, my_pubkey_suffix.as_deref()).into()
}

// ---------------------------------------------------------------------------
// 4. Reactions & Quoted Replies
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum InteractionMessageKindFfi {
    Text,
    Audio,
    Image,
    File,
}

impl From<InteractionMessageKindFfi> for protocol::InteractionMessageKind {
    fn from(k: InteractionMessageKindFfi) -> Self {
        match k {
            InteractionMessageKindFfi::Text => Self::Text,
            InteractionMessageKindFfi::Audio => Self::Audio,
            InteractionMessageKindFfi::Image => Self::Image,
            InteractionMessageKindFfi::File => Self::File,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TimelineMessageRefFfi {
    pub id: String,
    pub sender: String,
    pub content: String,
    pub kind: InteractionMessageKindFfi,
    pub timestamp_ms: u64,
    pub is_private: bool,
    pub sender_peer_id: Option<String>,
    pub sender_nostr_pubkey: Option<String>,
    pub wire_message_id: Option<String>,
    pub is_bridged: bool,
    pub bridge_radio_message_id_hint: Option<String>,
}

impl From<TimelineMessageRefFfi> for protocol::TimelineMessageRef {
    fn from(m: TimelineMessageRefFfi) -> Self {
        Self {
            id: m.id,
            sender: m.sender,
            content: m.content,
            kind: m.kind.into(),
            timestamp_ms: m.timestamp_ms,
            is_private: m.is_private,
            sender_peer_id: m.sender_peer_id,
            sender_nostr_pubkey: m.sender_nostr_pubkey,
            wire_message_id: m.wire_message_id,
            is_bridged: m.is_bridged,
            bridge_radio_message_id_hint: m.bridge_radio_message_id_hint,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MessageReactionCountFfi {
    pub emoji: String,
    pub count: u32,
    pub is_mine: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReactionTargetGroupFfi {
    pub message_id: String,
    pub reactions: Vec<MessageReactionCountFfi>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReactionSummaryPlanFfi {
    pub by_message: Vec<ReactionTargetGroupFfi>,
    pub control_message_ids: Vec<String>,
}

impl From<protocol::ReactionSummaryPlan> for ReactionSummaryPlanFfi {
    fn from(p: protocol::ReactionSummaryPlan) -> Self {
        Self {
            by_message: p
                .by_message
                .into_iter()
                .map(|g| ReactionTargetGroupFfi {
                    message_id: g.message_id,
                    reactions: g
                        .reactions
                        .into_iter()
                        .map(|r| MessageReactionCountFfi {
                            emoji: r.emoji,
                            count: r.count,
                            is_mine: r.is_mine,
                        })
                        .collect(),
                })
                .collect(),
            control_message_ids: p.control_message_ids,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReplyPreviewLabelsFfi {
    pub photo: String,
    pub voice: String,
    pub file: String,
}

impl From<ReplyPreviewLabelsFfi> for protocol::ReplyPreviewLabels {
    fn from(l: ReplyPreviewLabelsFfi) -> Self {
        Self {
            photo: l.photo,
            voice: l.voice,
            file: l.file,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReplyTargetPlanFfi {
    pub message_id: String,
    pub sender: String,
    pub snippet: String,
}

impl From<protocol::ReplyTargetPlan> for ReplyTargetPlanFfi {
    fn from(t: protocol::ReplyTargetPlan) -> Self {
        Self {
            message_id: t.message_id,
            sender: t.sender,
            snippet: t.snippet,
        }
    }
}

#[uniffi::export]
pub fn interaction_is_own_message(
    message: TimelineMessageRefFfi,
    my_peer_id: String,
    my_nickname: Option<String>,
) -> bool {
    let core_msg: protocol::TimelineMessageRef = message.into();
    protocol::is_own_message(&core_msg, &my_peer_id, my_nickname.as_deref())
}

#[uniffi::export]
pub fn interaction_reaction_target_id(message: TimelineMessageRefFfi) -> Option<String> {
    let core_msg: protocol::TimelineMessageRef = message.into();
    protocol::reaction_target_id(&core_msg)
}

#[uniffi::export]
pub fn interaction_aggregate_reactions(
    messages: Vec<TimelineMessageRefFfi>,
    my_peer_id: String,
    my_nickname: Option<String>,
    is_group: bool,
) -> ReactionSummaryPlanFfi {
    let core_msgs: Vec<protocol::TimelineMessageRef> =
        messages.into_iter().map(Into::into).collect();
    protocol::aggregate_reactions(&core_msgs, &my_peer_id, my_nickname.as_deref(), is_group).into()
}

#[uniffi::export]
pub fn interaction_is_reaction_removal(
    message: TimelineMessageRefFfi,
    conversation: Vec<TimelineMessageRefFfi>,
    my_peer_id: String,
    my_nickname: Option<String>,
    is_group: bool,
) -> bool {
    let core_msg: protocol::TimelineMessageRef = message.into();
    let core_conv: Vec<protocol::TimelineMessageRef> =
        conversation.into_iter().map(Into::into).collect();
    protocol::is_reaction_removal(
        &core_msg,
        &core_conv,
        &my_peer_id,
        my_nickname.as_deref(),
        is_group,
    )
}

#[uniffi::export]
pub fn interaction_should_notify_reaction(
    message: TimelineMessageRefFfi,
    conversation: Vec<TimelineMessageRefFfi>,
    my_peer_id: String,
    my_nickname: Option<String>,
    is_group: bool,
) -> bool {
    let core_msg: protocol::TimelineMessageRef = message.into();
    let core_conv: Vec<protocol::TimelineMessageRef> =
        conversation.into_iter().map(Into::into).collect();
    protocol::should_notify_reaction(
        &core_msg,
        &core_conv,
        &my_peer_id,
        my_nickname.as_deref(),
        is_group,
    )
}

#[uniffi::export]
pub fn interaction_latest_message_id_for_preview(
    messages: Vec<TimelineMessageRefFfi>,
    my_peer_id: String,
    my_nickname: Option<String>,
    is_group: bool,
) -> Option<String> {
    let core_msgs: Vec<protocol::TimelineMessageRef> =
        messages.into_iter().map(Into::into).collect();
    protocol::latest_message_id_for_preview(
        &core_msgs,
        &my_peer_id,
        my_nickname.as_deref(),
        is_group,
    )
}

#[uniffi::export]
pub fn interaction_can_reply(message: TimelineMessageRefFfi) -> bool {
    let core_msg: protocol::TimelineMessageRef = message.into();
    protocol::can_reply_to_message(&core_msg)
}

#[uniffi::export]
pub fn interaction_reply_preview(
    message: TimelineMessageRefFfi,
    labels: ReplyPreviewLabelsFfi,
) -> String {
    let core_msg: protocol::TimelineMessageRef = message.into();
    let core_labels: protocol::ReplyPreviewLabels = labels.into();
    protocol::reply_preview_for_message(&core_msg, &core_labels)
}

#[uniffi::export]
pub fn interaction_build_reply_target(
    message: TimelineMessageRefFfi,
    labels: ReplyPreviewLabelsFfi,
) -> Option<ReplyTargetPlanFfi> {
    let core_msg: protocol::TimelineMessageRef = message.into();
    let core_labels: protocol::ReplyPreviewLabels = labels.into();
    protocol::build_reply_target(&core_msg, &core_labels).map(Into::into)
}

#[uniffi::export]
pub fn interaction_find_quoted_message_id(
    messages: Vec<TimelineMessageRefFfi>,
    reply_message_id: String,
    quoted_sender: String,
    quoted_snippet: String,
    labels: ReplyPreviewLabelsFfi,
) -> Option<String> {
    let core_msgs: Vec<protocol::TimelineMessageRef> =
        messages.into_iter().map(Into::into).collect();
    let core_labels: protocol::ReplyPreviewLabels = labels.into();
    protocol::find_quoted_message_id(
        &core_msgs,
        &reply_message_id,
        &quoted_sender,
        &quoted_snippet,
        &core_labels,
    )
}

// ---------------------------------------------------------------------------
// 5. Mid-String UTF-16 Composer Mention & Command Suggestions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MentionQueryFfi {
    pub start_utf16: u32,
    pub end_utf16: u32,
    pub query: String,
}

impl From<protocol::MentionQuery> for MentionQueryFfi {
    fn from(q: protocol::MentionQuery) -> Self {
        Self {
            start_utf16: q.start_utf16,
            end_utf16: q.end_utf16,
            query: q.query,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MentionEditResultFfi {
    pub text: String,
    pub cursor_utf16: u32,
}

impl From<protocol::MentionEditResult> for MentionEditResultFfi {
    fn from(r: protocol::MentionEditResult) -> Self {
        Self {
            text: r.text,
            cursor_utf16: r.cursor_utf16,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ComposerCommandContextFfi {
    pub is_channel: bool,
    pub is_private: bool,
    pub is_location: bool,
}

impl From<ComposerCommandContextFfi> for protocol::ComposerCommandContext {
    fn from(c: ComposerCommandContextFfi) -> Self {
        Self {
            is_channel: c.is_channel,
            is_private: c.is_private,
            is_location: c.is_location,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ComposerCommandSuggestionFfi {
    pub command: String,
    pub aliases: Vec<String>,
    pub syntax: Option<String>,
    pub description: String,
    pub is_listed: bool,
    pub is_chosen: bool,
}

impl From<protocol::ComposerCommandSuggestion> for ComposerCommandSuggestionFfi {
    fn from(s: protocol::ComposerCommandSuggestion) -> Self {
        Self {
            command: s.command,
            aliases: s.aliases,
            syntax: s.syntax,
            description: s.description,
            is_listed: s.is_listed,
            is_chosen: s.is_chosen,
        }
    }
}

#[uniffi::export]
pub fn composer_mention_query_at_utf16(
    text: String,
    sel_start_utf16: u32,
    sel_end_utf16: u32,
) -> Option<MentionQueryFfi> {
    protocol::mention_query_at_utf16(&text, sel_start_utf16, sel_end_utf16).map(Into::into)
}

#[uniffi::export]
pub fn composer_complete_mention_utf16(
    text: String,
    start_utf16: u32,
    end_utf16: u32,
    nickname: String,
) -> Option<MentionEditResultFfi> {
    protocol::complete_mention_utf16(&text, start_utf16, end_utf16, &nickname).map(Into::into)
}

#[uniffi::export]
pub fn composer_append_mention_utf16(text: String, nickname: String) -> MentionEditResultFfi {
    protocol::append_mention_utf16(&text, &nickname).into()
}

#[uniffi::export]
pub fn composer_rank_mention_candidates(candidates: Vec<String>, query: String) -> Vec<String> {
    protocol::rank_mention_candidates(&candidates, &query)
}

#[uniffi::export]
pub fn composer_command_suggestions(
    input: String,
    context: ComposerCommandContextFfi,
) -> Vec<ComposerCommandSuggestionFfi> {
    protocol::composer_command_suggestions(&input, context.into())
        .into_iter()
        .map(Into::into)
        .collect()
}
