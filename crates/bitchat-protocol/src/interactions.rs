//! Cross-platform emoji reaction aggregation, removal/notification policy,
//! and quoted-reply preview/resolution engine.
//!
//! Unifies Android (`MessageReactions.kt`, `ReactionNotificationPolicy.kt`, `QuotedReplies.kt`)
//! and iOS (`MessageInteractionCodec`, `ReactionAggregator`, `QuotedReplies`).

use std::collections::{HashMap, HashSet};

use bitchat_wire::{
    cashu_extract_tokens, is_stable_private_media_id, mesh_message_stable_id, parse_reaction,
    reply_body_of, reply_matches_snippet, reply_single_line, reply_snippet, ParsedReaction,
    REACTION_SENT_TARGET_LEN,
};

use crate::nicknames::canonical_nickname;

pub const SYSTEM_SENDER: &str = "system";
pub const OWN_GEOHASH_SENDER_PREFIX: &str = "geohash:";
pub const CASHU_REPLY_PREVIEW: &str = "Cashu ecash";

/// Message content kind relevant to reactions and quoted replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InteractionMessageKind {
    Text,
    Audio,
    Image,
    File,
}

/// Minimal transport-neutral message view passed into reaction and quoted-reply algorithms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineMessageRef {
    pub id: String,
    pub sender: String,
    pub content: String,
    pub kind: InteractionMessageKind,
    pub timestamp_ms: u64,
    pub is_private: bool,
    pub sender_peer_id: Option<String>,
    pub sender_nostr_pubkey: Option<String>,
    pub wire_message_id: Option<String>,
    pub is_bridged: bool,
    pub bridge_radio_message_id_hint: Option<String>,
}

/// Aggregated count for one emoji reaction chip under a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageReactionCount {
    pub emoji: String,
    pub count: u32,
    pub is_mine: bool,
}

/// All surviving reaction chips for one target message ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReactionTargetGroup {
    pub message_id: String,
    pub reactions: Vec<MessageReactionCount>,
}

/// Complete reaction summary for a timeline: grouped chips + control message IDs to hide.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReactionSummaryPlan {
    pub by_message: Vec<ReactionTargetGroup>,
    pub control_message_ids: Vec<String>,
}

/// Localized media labels for quoted-reply previews.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyPreviewLabels {
    pub photo: String,
    pub voice: String,
    pub file: String,
}

impl ReplyPreviewLabels {
    pub fn english() -> Self {
        Self {
            photo: "Photo".to_owned(),
            voice: "Voice message".to_owned(),
            file: "File".to_owned(),
        }
    }
}

/// Resolved quote metadata when starting a reply to a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyTargetPlan {
    pub message_id: String,
    pub sender: String,
    pub snippet: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Reactor {
    Me,
    OtherPerson,
    Key(String),
}

fn is_mesh_peer_id_16_hex(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_message_reaction(msg: &TimelineMessageRef) -> Option<ParsedReaction> {
    if msg.kind != InteractionMessageKind::Text || msg.sender == SYSTEM_SENDER {
        return None;
    }
    parse_reaction(&msg.content)
}

fn short_reaction_key(id: &str) -> String {
    id.chars()
        .take(REACTION_SENT_TARGET_LEN)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Returns `true` when `msg` was sent by the current user.
///
/// Matches by peer ID (case-insensitive), `geohash:` local echo prefix, or (in private chats only)
/// exact nickname match so stored 1:1 chats survive peer ID rotation across sessions.
pub fn is_own_message(
    msg: &TimelineMessageRef,
    my_peer_id: &str,
    my_nickname: Option<&str>,
) -> bool {
    if let Some(ref sender_id) = msg.sender_peer_id {
        if sender_id.eq_ignore_ascii_case(my_peer_id)
            || sender_id.starts_with(OWN_GEOHASH_SENDER_PREFIX)
        {
            return true;
        }
        // An explicit non-matching sender_peer_id identifies another peer — never fall back to
        // nickname matching, which would let a peer sharing our nickname hijack Reactor::Me.
        return false;
    }
    if msg.sender_nostr_pubkey.is_some() {
        return false;
    }
    msg.is_private && my_nickname.is_some_and(|nick| !nick.is_empty() && msg.sender == nick)
}

fn reactor_of(
    msg: &TimelineMessageRef,
    my_peer_id: &str,
    my_nickname: Option<&str>,
    is_group: bool,
) -> Reactor {
    if is_own_message(msg, my_peer_id, my_nickname) {
        return Reactor::Me;
    }
    if msg.is_private && !is_group {
        return Reactor::OtherPerson;
    }
    if let Some(id) = msg
        .sender_nostr_pubkey
        .as_deref()
        .or(msg.sender_peer_id.as_deref())
    {
        Reactor::Key(id.to_ascii_lowercase())
    } else {
        Reactor::Key(format!("name:{}", msg.sender))
    }
}

/// Computes the cross-device shared target ID used to attach emoji reactions to `msg`, or `None`
/// when devices do not share a stable ID for this message.
pub fn reaction_target_id(msg: &TimelineMessageRef) -> Option<String> {
    if msg.sender == SYSTEM_SENDER {
        return None;
    }
    if msg.kind != InteractionMessageKind::Text {
        return msg.wire_message_id.clone().or_else(|| {
            (msg.is_private && is_stable_private_media_id(&msg.id)).then(|| msg.id.clone())
        });
    }
    if parse_message_reaction(msg).is_some() {
        return None;
    }
    if let Some(ref wire_id) = msg.wire_message_id {
        return Some(wire_id.clone());
    }
    if msg.is_bridged {
        if let Some(ref hint) = msg.bridge_radio_message_id_hint {
            if !hint.trim().is_empty() {
                return Some(hint.clone());
            }
        }
    }
    if msg.is_private {
        return Some(msg.id.clone());
    }
    let sender = msg.sender_peer_id.as_deref()?;
    if sender.starts_with(OWN_GEOHASH_SENDER_PREFIX) {
        return None;
    }
    if is_mesh_peer_id_16_hex(sender) {
        Some(mesh_message_stable_id(
            sender,
            msg.timestamp_ms,
            &msg.content,
        ))
    } else {
        Some(msg.id.clone())
    }
}

/// Aggregates all emoji reactions in `messages`, enforcing odd-count toggle semantics, direct-radio
/// over bridged tie-breaking, first-seen chip ordering, and hiding all reaction control rows.
pub fn aggregate_reactions(
    messages: &[TimelineMessageRef],
    my_peer_id: &str,
    my_nickname: Option<&str>,
    is_group: bool,
) -> ReactionSummaryPlan {
    let mut reactions: Vec<(&TimelineMessageRef, ParsedReaction)> = Vec::new();
    for msg in messages {
        if let Some(parsed) = parse_message_reaction(msg) {
            reactions.push((msg, parsed));
        }
    }
    if reactions.is_empty() {
        return ReactionSummaryPlan::default();
    }

    let mut control_set: HashSet<&str> = HashSet::with_capacity(reactions.len());
    let mut control_message_ids: Vec<String> = Vec::with_capacity(reactions.len());
    let mut wanted: HashSet<String> = HashSet::with_capacity(reactions.len());
    for (msg, parsed) in &reactions {
        if control_set.insert(msg.id.as_str()) {
            control_message_ids.push(msg.id.clone());
        }
        wanted.insert(short_reaction_key(&parsed.target_short_id));
    }

    // Match targets by 8-char prefix; direct radio beats bridged on tie.
    let mut targets: HashMap<String, (&TimelineMessageRef, String)> = HashMap::new();
    for msg in messages {
        if control_set.contains(msg.id.as_str()) {
            continue;
        }
        let Some(shared_id) = reaction_target_id(msg) else {
            continue;
        };
        let key = short_reaction_key(&shared_id);
        if wanted.contains(&key) {
            let replace = match targets.get(&key) {
                None => true,
                Some((existing, _)) => !msg.is_bridged || existing.is_bridged,
            };
            if replace {
                targets.insert(key, (msg, shared_id));
            }
        }
    }

    // Preserve first-seen target order and first-seen emoji order per target.
    let mut target_order: Vec<String> = Vec::new();
    let mut per_target: HashMap<String, Vec<(String, HashSet<Reactor>)>> = HashMap::new();

    for (msg, parsed) in &reactions {
        let key = short_reaction_key(&parsed.target_short_id);
        let Some((target, shared_id)) = targets.get(&key) else {
            continue;
        };
        if !starts_with_ignore_ascii_case(shared_id, &parsed.target_short_id) {
            continue;
        }
        if !per_target.contains_key(&target.id) {
            target_order.push(target.id.clone());
        }
        let emoji_list = per_target.entry(target.id.clone()).or_default();
        let reactor = reactor_of(msg, my_peer_id, my_nickname, is_group);
        if let Some((_, chosen_by)) = emoji_list.iter_mut().find(|(e, _)| *e == parsed.emoji) {
            if !chosen_by.insert(reactor.clone()) {
                chosen_by.remove(&reactor);
            }
        } else {
            let mut set = HashSet::new();
            set.insert(reactor);
            emoji_list.push((parsed.emoji.clone(), set));
        }
    }

    let mut by_message = Vec::new();
    for target_id in target_order {
        if let Some(emoji_list) = per_target.remove(&target_id) {
            let chips: Vec<MessageReactionCount> = emoji_list
                .into_iter()
                .filter(|(_, chosen)| !chosen.is_empty())
                .map(|(emoji, chosen)| MessageReactionCount {
                    emoji,
                    count: chosen.len() as u32,
                    is_mine: chosen.contains(&Reactor::Me),
                })
                .collect();
            if !chips.is_empty() {
                by_message.push(ReactionTargetGroup {
                    message_id: target_id,
                    reactions: chips,
                });
            }
        }
    }

    ReactionSummaryPlan {
        by_message,
        control_message_ids,
    }
}

fn stands_after(
    messages: &[TimelineMessageRef],
    exclude_id: Option<&str>,
    reaction: &ParsedReaction,
    reactor: &Reactor,
    my_peer_id: &str,
    my_nickname: Option<&str>,
    is_group: bool,
) -> bool {
    let target_key = short_reaction_key(&reaction.target_short_id);
    let count = messages
        .iter()
        .filter(|candidate| {
            if exclude_id.is_some_and(|ex| candidate.id == ex) {
                return false;
            }
            let Some(parsed) = parse_message_reaction(candidate) else {
                return false;
            };
            parsed.emoji == reaction.emoji
                && short_reaction_key(&parsed.target_short_id) == target_key
                && reactor_of(candidate, my_peer_id, my_nickname, is_group) == *reactor
        })
        .count();
    count % 2 == 1
}

/// Returns `true` iff `msg` is a reaction control that toggles OFF an earlier reaction by the
/// same reactor in `conversation`.
pub fn is_reaction_removal(
    msg: &TimelineMessageRef,
    conversation: &[TimelineMessageRef],
    my_peer_id: &str,
    my_nickname: Option<&str>,
    is_group: bool,
) -> bool {
    let Some(reaction) = parse_message_reaction(msg) else {
        return false;
    };
    let reactor = reactor_of(msg, my_peer_id, my_nickname, is_group);
    stands_after(
        conversation,
        Some(&msg.id),
        &reaction,
        &reactor,
        my_peer_id,
        my_nickname,
        is_group,
    )
}

/// Returns `true` when an arriving message warrants a notification (false only for reaction removals).
pub fn should_notify_reaction(
    msg: &TimelineMessageRef,
    conversation: &[TimelineMessageRef],
    my_peer_id: &str,
    my_nickname: Option<&str>,
    is_group: bool,
) -> bool {
    if parse_message_reaction(msg).is_none() {
        return true;
    }
    !is_reaction_removal(msg, conversation, my_peer_id, my_nickname, is_group)
}

/// Returns the ID of the newest message worth previewing in a conversation list, skipping
/// reactions that were toggled off together with their removal control.
pub fn latest_message_id_for_preview(
    messages: &[TimelineMessageRef],
    my_peer_id: &str,
    my_nickname: Option<&str>,
    is_group: bool,
) -> Option<String> {
    let last = messages.last()?;
    if parse_message_reaction(last).is_none() {
        return Some(last.id.clone());
    }
    for candidate in messages.iter().rev() {
        let Some(reaction) = parse_message_reaction(candidate) else {
            return Some(candidate.id.clone());
        };
        let reactor = reactor_of(candidate, my_peer_id, my_nickname, is_group);
        if stands_after(
            messages,
            None,
            &reaction,
            &reactor,
            my_peer_id,
            my_nickname,
            is_group,
        ) {
            return Some(candidate.id.clone());
        }
    }
    Some(last.id.clone())
}

// ---------------------------------------------------------------------------
// Quoted Replies
// ---------------------------------------------------------------------------

/// People's messages can be replied to; system lines, blank senders, and reactions cannot.
pub fn can_reply_to_message(msg: &TimelineMessageRef) -> bool {
    msg.sender != SYSTEM_SENDER
        && !msg.sender.trim().is_empty()
        && parse_message_reaction(msg).is_none()
}

// ---------------------------------------------------------------------------
// Anti-Spoof Unicode Action / Emote Parser (`* ... *`)
// ---------------------------------------------------------------------------

pub const ACTION_NAME_MAX_ACTOR_CHARS: usize = 50;
pub const ACTION_NAME_MAX_TARGET_CHARS: usize = 32;
pub const ACTION_NAME_MAX_INTERIOR_ZWNJ: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionEmoteKind {
    Hug,
    Slap,
    Wave,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedActionEmote {
    pub kind: ActionEmoteKind,
    pub actor: String,
    pub target: String,
    pub is_android_interop: bool,
}

/// Returns `true` if `c` is a forbidden control, format, default-ignorable, or spoofing invisible
/// scalar in an action/emote display name (`U+2800`, `U+FFFC`, `U+FFFD`, `U+1D159`, bidi overrides,
/// zero-width spaces/joiners except interior letter-surrounded `U+200C`).
pub fn is_forbidden_action_name_scalar(c: char) -> bool {
    use icu_properties::props::GeneralCategory;
    use icu_properties::CodePointMapData;

    if c == '\u{200C}' {
        return false; // ZWNJ is validated separately (interior, letter-surrounded, <= 2).
    }
    if matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'
            | '\u{200D}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFFC}'
            | '\u{FFFD}'
            | '\u{1D159}'
            | '\u{E0000}'..='\u{E0FFF}'
    ) {
        return true;
    }
    let gc = CodePointMapData::<GeneralCategory>::new().get(c);
    matches!(
        gc,
        GeneralCategory::Control
            | GeneralCategory::Format
            | GeneralCategory::Surrogate
            | GeneralCategory::PrivateUse
            | GeneralCategory::Unassigned
            | GeneralCategory::LineSeparator
            | GeneralCategory::ParagraphSeparator
    )
}

/// Validates an actor or target display name inside an action/emote line against Unicode spoofing:
/// - Non-empty, non-blank, `<= max_chars` Unicode scalars
/// - Rejects control/format/default-ignorable/`U+2800`/`U+FFFC`/`U+FFFD`/`U+1D159`
/// - Permits at most `2` interior `U+200C` (ZWNJ), each strictly surrounded by letters
/// - Rejects URL-spoofing markers (`://`, `www.`, `http:`, `https:`)
pub fn is_valid_action_name_token(token: &str, max_chars: usize) -> bool {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed != token {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("://")
        || lower.contains("www.")
        || lower.starts_with("http:")
        || lower.starts_with("https:")
    {
        return false;
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.is_empty() || chars.len() > max_chars {
        return false;
    }
    let mut has_visible = false;
    let mut zwnj_count = 0usize;
    for (idx, &ch) in chars.iter().enumerate() {
        if is_forbidden_action_name_scalar(ch) {
            return false;
        }
        if ch == '\u{200C}' {
            zwnj_count += 1;
            if zwnj_count > ACTION_NAME_MAX_INTERIOR_ZWNJ
                || idx == 0
                || idx + 1 >= chars.len()
                || !chars[idx - 1].is_alphabetic()
                || !chars[idx + 1].is_alphabetic()
            {
                return false;
            }
            continue;
        }
        if !ch.is_whitespace() {
            has_visible = true;
        }
    }
    has_visible
}

/// Parses an IRC-style `* ... *` action/emote message across the 3 canonical public+private
/// templates (`hugs`, `slaps ... around a bit with a large trout`, `waves at`) plus 2 Android
/// public interop templates (`sent ... a warm hug`, `slapped ... around a bit with a large trout`).
pub fn parse_action_emote(content: &str, is_private: bool) -> Option<ParsedActionEmote> {
    let trimmed = content.trim();
    let inner = trimmed.strip_prefix('*')?.strip_suffix('*')?.trim();
    if inner.is_empty() {
        return None;
    }

    let validate_pair = |actor: &str, target: &str, kind: ActionEmoteKind, android: bool| {
        let a = actor.trim();
        let t = target.trim().strip_prefix('@').unwrap_or(target.trim());
        if is_valid_action_name_token(a, ACTION_NAME_MAX_ACTOR_CHARS)
            && is_valid_action_name_token(t, ACTION_NAME_MAX_TARGET_CHARS)
        {
            Some(ParsedActionEmote {
                kind,
                actor: a.to_owned(),
                target: t.to_owned(),
                is_android_interop: android,
            })
        } else {
            None
        }
    };

    // 1. Canonical public+private templates:
    if let Some(body) = inner.strip_suffix(" around a bit with a large trout") {
        if let Some((actor, target)) = body.split_once(" slaps ") {
            return validate_pair(actor, target, ActionEmoteKind::Slap, false);
        }
        // Android public interop template: `* <actor> slapped <target> around a bit with a large trout *`
        if !is_private {
            if let Some((actor, target)) = body.split_once(" slapped ") {
                return validate_pair(actor, target, ActionEmoteKind::Slap, true);
            }
        }
    }
    if let Some((actor, target)) = inner.split_once(" hugs ") {
        return validate_pair(actor, target, ActionEmoteKind::Hug, false);
    }
    if let Some((actor, target)) = inner.split_once(" waves at ") {
        return validate_pair(actor, target, ActionEmoteKind::Wave, false);
    }
    // Android public interop template: `* <actor> sent <target> a warm hug *`
    if !is_private {
        if let Some(body) = inner.strip_suffix(" a warm hug") {
            if let Some((actor, target)) = body.split_once(" sent ") {
                return validate_pair(actor, target, ActionEmoteKind::Hug, true);
            }
        }
    }
    None
}

/// Builds a one-line preview describing `msg` for quote headers, redacting Cashu ecash tokens.
pub fn reply_preview_for_message(msg: &TimelineMessageRef, labels: &ReplyPreviewLabels) -> String {
    match msg.kind {
        InteractionMessageKind::Image => labels.photo.clone(),
        InteractionMessageKind::Audio => labels.voice.clone(),
        InteractionMessageKind::File => labels.file.clone(),
        InteractionMessageKind::Text => {
            let body = reply_body_of(&msg.content);
            if !cashu_extract_tokens(&body, 1).is_empty() {
                CASHU_REPLY_PREVIEW.to_owned()
            } else {
                reply_single_line(&body)
            }
        }
    }
}

/// Builds the reply target for starting a quoted reply to `msg`, or `None` if unquotable.
pub fn build_reply_target(
    msg: &TimelineMessageRef,
    labels: &ReplyPreviewLabels,
) -> Option<ReplyTargetPlan> {
    if !can_reply_to_message(msg) {
        return None;
    }
    let snippet = reply_snippet(&reply_preview_for_message(msg, labels));
    if snippet.is_empty() {
        return None;
    }
    Some(ReplyTargetPlan {
        message_id: msg.id.clone(),
        sender: msg.sender.clone(),
        snippet,
    })
}

/// Resolves the ID of the earlier message quoted by `reply_message_id`, scanning backwards from
/// the reply position. Uses NFC case-insensitive sender matching, never passes raw paths/markers
/// for media messages, and falls back to English media labels for cross-locale interop.
pub fn find_quoted_message_id(
    messages: &[TimelineMessageRef],
    reply_message_id: &str,
    quoted_sender: &str,
    quoted_snippet: &str,
    labels: &ReplyPreviewLabels,
) -> Option<String> {
    let search_end = messages
        .iter()
        .rposition(|m| m.id == reply_message_id)
        .unwrap_or(messages.len());
    let target_sender = canonical_nickname(quoted_sender);
    let english = ReplyPreviewLabels::english();

    for candidate in messages[..search_end].iter().rev() {
        if !can_reply_to_message(candidate) {
            continue;
        }
        if canonical_nickname(&candidate.sender) != target_sender {
            continue;
        }
        let is_text = candidate.kind == InteractionMessageKind::Text;
        let raw_body = is_text.then_some(candidate.content.as_str());
        let localized_preview = reply_preview_for_message(candidate, labels);
        if reply_matches_snippet(quoted_snippet, &localized_preview, raw_body) {
            return Some(candidate.id.clone());
        }
        if !is_text && *labels != english {
            let english_preview = reply_preview_for_message(candidate, &english);
            if reply_matches_snippet(quoted_snippet, &english_preview, None) {
                return Some(candidate.id.clone());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitchat_wire::encode_reaction;

    fn text_msg(
        id: &str,
        sender: &str,
        content: &str,
        is_private: bool,
        sender_peer_id: Option<&str>,
    ) -> TimelineMessageRef {
        TimelineMessageRef {
            id: id.into(),
            sender: sender.into(),
            content: content.into(),
            kind: InteractionMessageKind::Text,
            timestamp_ms: 1_000,
            is_private,
            sender_peer_id: sender_peer_id.map(str::to_owned),
            sender_nostr_pubkey: None,
            wire_message_id: None,
            is_bridged: false,
            bridge_radio_message_id_hint: None,
        }
    }

    #[test]
    fn dm_collapses_other_peer_across_transports_while_group_isolates_members() {
        let base = text_msg("msg-12345678", "alice", "hello", true, Some("peer-a"));
        let r1 = text_msg(
            "r1",
            "alice",
            &encode_reaction("👍", "msg-12345678"),
            true,
            Some("peer-a"),
        );
        // Same person reacting over Nostr with different transport ID toggles OFF in 1:1 DM.
        let r2 = text_msg(
            "r2",
            "alice",
            &encode_reaction("👍", "msg-12345678"),
            true,
            Some("nostr_deadbeef"),
        );
        let dm_messages = vec![base.clone(), r1.clone(), r2.clone()];

        let dm_summary = aggregate_reactions(&dm_messages, "me-peer", Some("me"), false);
        assert!(dm_summary.by_message.is_empty());
        assert_eq!(dm_summary.control_message_ids.len(), 2);
        assert!(is_reaction_removal(
            &r2,
            &dm_messages,
            "me-peer",
            Some("me"),
            false
        ));
        assert!(!should_notify_reaction(
            &r2,
            &dm_messages,
            "me-peer",
            Some("me"),
            false
        ));
        assert_eq!(
            latest_message_id_for_preview(&dm_messages, "me-peer", Some("me"), false).as_deref(),
            Some("msg-12345678")
        );

        // In a group, peer-a and nostr_deadbeef are distinct members -> count = 2!
        let grp_summary = aggregate_reactions(&dm_messages, "me-peer", Some("me"), true);
        assert_eq!(grp_summary.by_message.len(), 1);
        assert_eq!(grp_summary.by_message[0].reactions[0].count, 2);
        assert!(!is_reaction_removal(
            &r2,
            &dm_messages,
            "me-peer",
            Some("me"),
            true
        ));
    }

    #[test]
    fn bridged_vs_direct_radio_tiebreaker_prefers_direct_radio() {
        let radio_id = mesh_message_stable_id("0123456789abcdef", 1_000, "hi mesh");
        let mut bridged = text_msg("bridged-row", "alice#1234", "hi mesh", false, None);
        bridged.is_bridged = true;
        bridged.bridge_radio_message_id_hint = Some(radio_id.clone());

        let direct = text_msg(
            "direct-row",
            "alice",
            "hi mesh",
            false,
            Some("0123456789abcdef"),
        );
        let react = text_msg(
            "r1",
            "me",
            &encode_reaction("🔥", &radio_id),
            false,
            Some("me-peer"),
        );

        let summary = aggregate_reactions(&[bridged, direct, react], "me-peer", Some("me"), false);
        assert_eq!(summary.by_message.len(), 1);
        assert_eq!(summary.by_message[0].message_id, "direct-row");
        assert!(summary.by_message[0].reactions[0].is_mine);
    }

    #[test]
    fn quoted_reply_redacts_cashu_and_matches_english_media_fallback() {
        let spanish = ReplyPreviewLabels {
            photo: "Foto".into(),
            voice: "Nota de voz".into(),
            file: "Archivo".into(),
        };
        let mut photo = text_msg(
            "m-photo",
            "Cafe\u{0301}",
            "/tmp/secret_path.jpg",
            true,
            Some("p1"),
        );
        photo.kind = InteractionMessageKind::Image;

        let reply = text_msg("m-reply", "me", "> @CAFÉ: Photo\nnice!", true, Some("me"));
        // Media path never matches raw body, while English "Photo" matches under Spanish locale!
        assert_eq!(
            find_quoted_message_id(
                &[photo.clone(), reply.clone()],
                "m-reply",
                "CAFÉ",
                "secret_path",
                &spanish
            ),
            None
        );
        assert_eq!(
            find_quoted_message_id(&[photo, reply], "m-reply", "CAFÉ", "Photo", &spanish)
                .as_deref(),
            Some("m-photo")
        );

        // Cashu preview redaction
        let cashu_msg = text_msg(
            "m-cashu",
            "alice",
            "here cashuAeyJ0b2tlbiI6W3sibWludCI6Imh0dHBzOi8vbWludC5leGFtcGxlLmNvbSIsInByb29mcyI6W3siYW1vdW50IjoxLCJpZCI6IjAwYWQiLCJzZWNyZXQiOiJzIiwiQyI6IjAyIn1dfV19",
            true,
            Some("p1"),
        );
        assert_eq!(
            reply_preview_for_message(&cashu_msg, &spanish),
            CASHU_REPLY_PREVIEW
        );
    }
}
