//! Pure deterministic Place Feed / Location Notes domain helpers:
//! nickname sanitization, NIP-10 threading, NIP-13 passive PoW validation,
//! NIP-25 emoji reaction parsing, NIP-40 expiration, NIP-92 `imeta` attachments,
//! NIP-09 deletion tracking, engagement scoring, and deterministic sorting/filtering.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::event::NostrEvent;
use crate::friend_invite::normalize_nostr_pubkey;
use crate::pow::calculate_difficulty;
use crate::relays::validate_remote_https_url;

pub const PLACE_FEED_MAX_CONTENT_CHARS: usize = 16_000;
pub const PLACE_FEED_MAX_COMPOSER_BYTES: usize = 512;
pub const PLACE_FEED_MAX_NICKNAME_UTF8_BYTES: usize = 32;
/// Minimum NIP-13 PoW bits to earn verified-PoW status & engagement bonus (matches iOS & Android).
pub const PLACE_FEED_VERIFIED_POW_THRESHOLD_BITS: u32 = 8;
pub const PLACE_FEED_MAX_ATTACHMENTS_PER_NOTE: usize = 4;
pub const PLACE_FEED_MAX_DELETION_TAGS_PER_EVENT: usize = 64;
pub const PLACE_FEED_MAX_TRACKED_DELETIONS: usize = 2_000;
pub const PLACE_FEED_MAX_PENDING_DELETERS_PER_TARGET: usize = 8;
pub const PLACE_FEED_CLOCK_SKEW_ALLOWANCE_SECS: i64 = 300;
pub const PLACE_FEED_MAX_DIM_VALUE: u32 = 100_000;

const KIND_TEXT_NOTE: u32 = 1;
const KIND_DELETION: u32 = 5;
const KIND_REACTION: u32 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceFeedSort {
    Latest,
    Top,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceFeedFilter {
    All,
    LocalOnly,
    VerifiedPow,
    Trusted,
}

/// Lightweight summary of a Place Feed post used for deterministic organizing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceFeedPostSummary {
    pub id: String,
    pub pubkey: String,
    pub content: String,
    pub created_at_secs: i64,
    pub nickname: Option<String>,
    pub is_urgent: bool,
    pub pow_difficulty: u32,
    pub is_teleported: bool,
    pub reply_count: u32,
    pub reaction_count: u32,
    pub is_trusted: bool,
}

/// Parsed NIP-10 thread reference from a kind-1 note's tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceFeedThreadReference {
    pub root_event_id: String,
    pub reply_event_id: Option<String>,
    pub reply_author_pubkey: Option<String>,
}

/// Parsed NIP-25 kind-7 reaction target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceFeedReactionTarget {
    pub target_event_id: String,
    pub emoji: String,
}

/// Validated NIP-92 `imeta` image attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceFeedMediaAttachment {
    pub url: String,
    pub mime_type: String,
    pub sha256_hex: String,
    pub size_bytes: Option<u32>,
    pub dimensions: Option<String>,
}

/// Parsed verified kind-1 Place Feed note ready for timeline insertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPlaceFeedNote {
    pub id: String,
    pub pubkey: String,
    pub content: String,
    pub created_at_secs: i64,
    pub nickname: Option<String>,
    pub geohash: String,
    pub expires_at_secs: Option<i64>,
    pub root_event_id: Option<String>,
    pub reply_to_event_id: Option<String>,
    pub pow_difficulty: u32,
    pub is_teleported: bool,
    pub attachments: Vec<PlaceFeedMediaAttachment>,
}

/// Parsed verified kind-5 NIP-09 deletion event targets and optional matched cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPlaceFeedDeletion {
    pub deleter_pubkey: String,
    pub target_ids: Vec<String>,
    pub matched_geohash: Option<String>,
}

// ---------------------------------------------------------------------------
// Identifier, Expiration, PoW, Threading, Reaction & Media Helpers
// ---------------------------------------------------------------------------

/// Returns `true` when `value` is 1..=64 ASCII hex characters (matches `NostrProtocol.isValidHexIdentifier`).
pub fn is_valid_hex_identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Decodes either a 64-char hex pubkey or an `npub1...` Bech32 string into lowercase 64-char hex.
pub fn place_feed_normalize_pubkey_hex(raw: &str) -> Option<String> {
    normalize_nostr_pubkey(raw).map(|(hex, _)| hex)
}

/// Parses a NIP-40 `expiration` tag value into Unix seconds.
///
/// Like iOS, this accepts any finite number: zero, negative and fractional values are times (the
/// first two long past), not a missing expiration that would keep the note forever.
pub fn parse_expiration_epoch_secs(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if let Ok(parsed) = trimmed.parse::<i64>() {
        return Some(parsed);
    }
    let parsed: f64 = trimmed.parse().ok()?;
    // The float-to-integer cast saturates at the `i64` bounds.
    parsed.is_finite().then(|| parsed.floor() as i64)
}

/// Clamps an inbound note timestamp to `now_secs + PLACE_FEED_CLOCK_SKEW_ALLOWANCE_SECS`.
pub fn clamp_place_feed_created_at(created_at_secs: i64, now_secs: i64) -> i64 {
    created_at_secs.min(now_secs.saturating_add(PLACE_FEED_CLOCK_SKEW_ALLOWANCE_SECS))
}

/// Passive read-only NIP-13 PoW validator matching iOS & Android `validatedPoWDifficulty`.
/// Returns the committed target difficulty if `["nonce", _, <target>]` is in `1..=256` and
/// `id_hex` has at least that many leading zero bits; else `0`.
pub fn validated_pow_difficulty(id_hex: &str, tags: &[Vec<String>]) -> u32 {
    let Some(nonce_tag) = tags.iter().find(|t| t.len() >= 3 && t[0] == "nonce") else {
        return 0;
    };
    let Ok(committed) = nonce_tag[2].parse::<u32>() else {
        return 0;
    };
    if committed == 0 || committed > 256 {
        return 0;
    }
    let normalized = id_hex.trim().to_ascii_lowercase();
    if !is_hex64(&normalized) {
        return 0;
    }
    let leading_zeros = calculate_difficulty(&normalized);
    if leading_zeros >= committed {
        committed
    } else {
        0
    }
}

/// Parses a NIP-10 thread reference from a kind-1 note's tags.
/// Prefers marked `e` tags (`root` / `reply`, ignoring `mention`); falls back to positional
/// `e` tags when no markers are present. Matches iOS & Android `parseThreadReference`.
pub fn parse_thread_reference(tags: &[Vec<String>]) -> Option<PlaceFeedThreadReference> {
    let mut marked_root: Option<String> = None;
    let mut marked_reply: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut reply_author_pubkey: Option<String> = None;

    for tag in tags {
        if tag.len() < 2 {
            continue;
        }
        if tag[0].eq_ignore_ascii_case("e") {
            let candidate = tag[1].trim().to_ascii_lowercase();
            if !is_valid_hex_identifier(&candidate) {
                continue;
            }
            let marker = if tag.len() >= 4 {
                tag[3].trim().to_ascii_lowercase()
            } else {
                String::new()
            };
            match marker.as_str() {
                "root" => {
                    if marked_root.is_none() {
                        marked_root = Some(candidate);
                    }
                }
                "reply" => {
                    marked_reply = Some(candidate);
                }
                "mention" => continue,
                _ => positional.push(candidate),
            }
        } else if tag[0].eq_ignore_ascii_case("p") {
            let candidate = tag[1].trim().to_ascii_lowercase();
            if is_valid_hex_identifier(&candidate) {
                reply_author_pubkey = Some(candidate);
            }
        }
    }

    if let Some(root) = marked_root {
        let reply = marked_reply.filter(|r| r != &root);
        return Some(PlaceFeedThreadReference {
            root_event_id: root,
            reply_event_id: reply,
            reply_author_pubkey,
        });
    }
    if let Some(reply_only) = marked_reply {
        return Some(PlaceFeedThreadReference {
            root_event_id: reply_only,
            reply_event_id: None,
            reply_author_pubkey,
        });
    }
    let first = positional.first()?.clone();
    let last = if positional.len() > 1 {
        positional.last().cloned().filter(|l| l != &first)
    } else {
        None
    };
    Some(PlaceFeedThreadReference {
        root_event_id: first,
        reply_event_id: last,
        reply_author_pubkey,
    })
}

fn is_emoji_base_scalar(c: char) -> bool {
    let cp = c as u32;
    (0x1F000..=0x1FAFF).contains(&cp)
        || (0x2600..=0x27BF).contains(&cp)
        || (0x2300..=0x23FF).contains(&cp)
        || (0x2B00..=0x2BFF).contains(&cp)
        || matches!(
            cp,
            0x2194..=0x2199
                | 0x21A9
                | 0x21AA
                | 0x24C2
                | 0x25AA
                | 0x25AB
                | 0x25B6
                | 0x25C0
                | 0x25FB..=0x25FE
                | 0x2934
                | 0x2935
                | 0x203C | 0x2049 | 0x2122 | 0x2139 | 0x00A9 | 0x00AE | 0x3030 | 0x303D | 0x3297 | 0x3299
        )
}

fn is_regional_indicator(c: char) -> bool {
    (0x1F1E6..=0x1F1FF).contains(&(c as u32))
}

fn is_skin_tone_modifier(c: char) -> bool {
    (0x1F3FB..=0x1F3FF).contains(&(c as u32))
}

fn is_variation_selector(c: char) -> bool {
    matches!(c as u32, 0xFE0E | 0xFE0F)
}

fn is_keycap_base(c: char) -> bool {
    c.is_ascii_digit() || c == '#' || c == '*'
}

fn is_single_emoji_grapheme(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    if chars.is_empty() {
        return false;
    }

    // 1. Flag pair: exactly two regional indicator symbols.
    if chars.len() == 2 && is_regional_indicator(chars[0]) && is_regional_indicator(chars[1]) {
        return true;
    }

    // 2. Keycap sequence: [0-9#*] + optional VS16 + U+20E3.
    if is_keycap_base(chars[0]) {
        return matches!(
            chars.as_slice(),
            [_, '\u{20E3}'] | [_, '\u{FE0F}', '\u{20E3}']
        );
    }

    // 3. Subdivision flag tag sequence: U+1F3F4 + tag chars (U+E0020..=U+E007E) + U+E007F.
    if chars[0] == '\u{1F3F4}' && chars.len() >= 3 && *chars.last().unwrap() == '\u{E007F}' {
        return chars[1..chars.len() - 1]
            .iter()
            .all(|&c| (0xE0020..=0xE007E).contains(&(c as u32)));
    }

    // 4. Standard emoji or ZWJ emoji sequence:
    //    emoji_base [VS] [skin_tone] (ZWJ emoji_base [VS] [skin_tone])*
    let mut i = 0;
    loop {
        if i >= chars.len() || !is_emoji_base_scalar(chars[i]) || is_regional_indicator(chars[i]) {
            return false;
        }
        i += 1;
        while i < chars.len()
            && (is_variation_selector(chars[i]) || is_skin_tone_modifier(chars[i]))
        {
            i += 1;
        }
        if i == chars.len() {
            return true;
        }
        if chars[i] == '\u{200D}' {
            i += 1;
            if i >= chars.len() {
                return false;
            }
            continue;
        }
        return false;
    }
}

/// Normalizes NIP-25 reaction content: empty or `"+"` maps to `"❤️"`, `"-"` is ignored,
/// and custom strings are restricted to a single emoji grapheme cluster (`<= 16` UTF-8 bytes).
pub fn normalize_reaction_content(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "+" {
        return Some("❤️".to_owned());
    }
    if trimmed == "-" || trimmed.len() > 16 {
        return None;
    }
    if is_single_emoji_grapheme(trimmed) {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

/// Parses a NIP-25 kind-7 reaction event into its target event ID (first valid `e` tag, ignoring
/// any later ones, as on iOS) and normalized emoji.
pub fn parse_reaction_target(event: &NostrEvent) -> Option<PlaceFeedReactionTarget> {
    if event.kind != KIND_REACTION {
        return None;
    }
    let emoji = normalize_reaction_content(&event.content)?;
    let target = event.tags.iter().find_map(|tag| {
        if tag.len() >= 2 && tag[0].eq_ignore_ascii_case("e") {
            let candidate = tag[1].trim().to_ascii_lowercase();
            is_valid_hex_identifier(&candidate).then_some(candidate)
        } else {
            None
        }
    })?;
    Some(PlaceFeedReactionTarget {
        target_event_id: target,
        emoji,
    })
}

/// Validates a safe `"WxH"` image dimension string where both integers are in `1..=100_000`.
pub fn parse_safe_dimensions(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let (w_str, h_str) = lower.split_once('x')?;
    if w_str.is_empty()
        || h_str.is_empty()
        || !w_str.bytes().all(|b| b.is_ascii_digit())
        || !h_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let w: u32 = w_str.parse().ok()?;
    let h: u32 = h_str.parse().ok()?;
    if (1..=PLACE_FEED_MAX_DIM_VALUE).contains(&w) && (1..=PLACE_FEED_MAX_DIM_VALUE).contains(&h) {
        Some(format!("{w}x{h}"))
    } else {
        None
    }
}

/// Encodes a [`PlaceFeedMediaAttachment`] as a NIP-92 `imeta` tag matching iOS & Android.
pub fn encode_imeta_tag(attachment: &PlaceFeedMediaAttachment) -> Vec<String> {
    let mut fields = vec![
        "imeta".to_owned(),
        format!("url {}", attachment.url),
        format!("m {}", attachment.mime_type.to_ascii_lowercase()),
        format!("x {}", attachment.sha256_hex.to_ascii_lowercase()),
    ];
    if let Some(size) = attachment.size_bytes.filter(|&s| s > 0) {
        fields.push(format!("size {size}"));
    }
    if let Some(dim) = attachment
        .dimensions
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        fields.push(format!("dim {dim}"));
    }
    fields
}

/// Parses up to [`PLACE_FEED_MAX_ATTACHMENTS_PER_NOTE`] validated NIP-92 `imeta` image tags.
/// Rejects non-HTTPS URLs, local/private hosts, non-image or overlong MIME types, and
/// missing/invalid/duplicate 64-char SHA-256 hashes.
pub fn parse_media_attachments(tags: &[Vec<String>]) -> Vec<PlaceFeedMediaAttachment> {
    let mut attachments = Vec::new();
    let mut seen_hashes: HashSet<String> = HashSet::new();

    for tag in tags {
        if tag.len() < 2 || !tag[0].eq_ignore_ascii_case("imeta") {
            continue;
        }
        let mut url_str: Option<&str> = None;
        let mut mime_type: Option<String> = None;
        let mut mime_invalid = false;
        let mut sha256_hex: Option<String> = None;
        let mut size_bytes: Option<u32> = None;
        let mut dimensions: Option<String> = None;

        for field in &tag[1..] {
            let Some((raw_key, raw_val)) = field.split_once(' ') else {
                continue;
            };
            if raw_key.is_empty() {
                continue;
            }
            let val = raw_val.trim();
            if val.is_empty() {
                continue;
            }
            if raw_key.eq_ignore_ascii_case("url") {
                url_str = Some(val);
            } else if raw_key.eq_ignore_ascii_case("m") {
                if val.len() <= 64 {
                    mime_type = Some(val.to_ascii_lowercase());
                } else {
                    mime_invalid = true;
                }
            } else if raw_key.eq_ignore_ascii_case("x") {
                let lower = val.to_ascii_lowercase();
                if is_hex64(&lower) {
                    sha256_hex = Some(lower);
                }
            } else if raw_key.eq_ignore_ascii_case("size") {
                if let Ok(sz) = val.parse::<u32>() {
                    if sz > 0 {
                        size_bytes = Some(sz);
                    }
                }
            } else if raw_key.eq_ignore_ascii_case("dim") {
                dimensions = parse_safe_dimensions(val);
            }
        }

        let Some(raw_url) = url_str else {
            continue;
        };
        let Some(validated_url) = validate_remote_https_url(raw_url) else {
            continue;
        };
        let Some(hash) = sha256_hex else {
            continue;
        };
        if mime_invalid {
            continue;
        }
        let Some(mime) = mime_type.filter(|m| m.starts_with("image/")) else {
            continue;
        };
        if !seen_hashes.insert(hash.clone()) {
            continue;
        }

        attachments.push(PlaceFeedMediaAttachment {
            url: validated_url,
            mime_type: mime,
            sha256_hex: hash,
            size_bytes,
            dimensions,
        });
        if attachments.len() >= PLACE_FEED_MAX_ATTACHMENTS_PER_NOTE {
            break;
        }
    }
    attachments
}

/// Parses a verified kind-1 Nostr event into a Place Feed note scoped to `valid_geohashes`.
/// Ignores untrusted `["t", "urgent"]` tags, enforces content size and NIP-40 expiration,
/// and clamps future `created_at` skew to `now_secs + 300s`.
pub fn parse_place_feed_text_note(
    event: &NostrEvent,
    valid_geohashes: &[String],
    now_secs: i64,
) -> Option<ParsedPlaceFeedNote> {
    if event.kind != KIND_TEXT_NOTE {
        return None;
    }
    if event.content.encode_utf16().count() > PLACE_FEED_MAX_CONTENT_CHARS {
        return None;
    }

    let valid_set: HashSet<String> = valid_geohashes
        .iter()
        .map(|g| g.to_ascii_lowercase())
        .collect();

    let mut matched_geohash: Option<String> = None;
    let mut nickname: Option<String> = None;
    let mut expires_at_secs: Option<i64> = None;
    let mut is_teleported = false;

    for tag in &event.tags {
        if tag.len() < 2 {
            continue;
        }
        if tag[0].eq_ignore_ascii_case("g") {
            if matched_geohash.is_none() {
                let candidate = tag[1].to_ascii_lowercase();
                if valid_set.contains(&candidate) {
                    matched_geohash = Some(candidate);
                }
            }
        } else if tag[0].eq_ignore_ascii_case("n") {
            if nickname.is_none() {
                nickname = sanitize_place_feed_nickname(&tag[1]);
            }
        } else if tag[0].eq_ignore_ascii_case("expiration") {
            if expires_at_secs.is_none() {
                expires_at_secs = parse_expiration_epoch_secs(&tag[1]);
            }
        } else if tag[0].eq_ignore_ascii_case("t") && tag[1].eq_ignore_ascii_case("teleport") {
            is_teleported = true;
        }
    }

    let geohash = matched_geohash?;
    if let Some(exp) = expires_at_secs {
        if exp <= now_secs {
            return None;
        }
    }

    let thread_ref = parse_thread_reference(&event.tags);
    let pow_difficulty = validated_pow_difficulty(&event.id, &event.tags);
    let attachments = parse_media_attachments(&event.tags);

    Some(ParsedPlaceFeedNote {
        id: event.id.to_ascii_lowercase(),
        pubkey: event.pubkey.to_ascii_lowercase(),
        content: event.content.clone(),
        created_at_secs: clamp_place_feed_created_at(event.created_at, now_secs),
        nickname,
        geohash,
        expires_at_secs,
        root_event_id: thread_ref.as_ref().map(|r| r.root_event_id.clone()),
        reply_to_event_id: thread_ref.and_then(|r| r.reply_event_id),
        pow_difficulty,
        is_teleported,
        attachments,
    })
}

/// Parses a verified kind-5 NIP-09 deletion event into up to 64 valid 64-hex target IDs
/// and optional matched geohash cell.
pub fn parse_place_feed_deletion(
    event: &NostrEvent,
    valid_geohashes: &[String],
) -> Option<ParsedPlaceFeedDeletion> {
    if event.kind != KIND_DELETION {
        return None;
    }
    let mut target_ids = Vec::new();
    for tag in &event.tags {
        if tag.len() < 2 || !tag[0].eq_ignore_ascii_case("e") {
            continue;
        }
        if target_ids.len() >= PLACE_FEED_MAX_DELETION_TAGS_PER_EVENT {
            break;
        }
        let target = tag[1].trim().to_ascii_lowercase();
        if is_hex64(&target) {
            target_ids.push(target);
        }
    }
    let valid_set: HashSet<String> = valid_geohashes
        .iter()
        .map(|g| g.to_ascii_lowercase())
        .collect();
    let matched_geohash = event.tags.iter().find_map(|tag| {
        if tag.len() >= 2 && tag[0].eq_ignore_ascii_case("g") {
            let candidate = tag[1].to_ascii_lowercase();
            valid_set.contains(&candidate).then_some(candidate)
        } else {
            None
        }
    });
    Some(ParsedPlaceFeedDeletion {
        deleter_pubkey: event.pubkey.to_ascii_lowercase(),
        target_ids,
        matched_geohash,
    })
}

// ---------------------------------------------------------------------------
// Bounded Deletion Tombstone & Out-of-Order Pending Deletion Tracker
// ---------------------------------------------------------------------------

/// Tracks deleted Place Feed event IDs and author-scoped pending deletions
/// (when a NIP-09 deletion arrives before its target during descending relay backfill).
#[derive(Debug, Default, Clone)]
pub struct PlaceFeedDeletionTracker {
    deleted_ids: HashSet<String>,
    deleted_order: VecDeque<String>,
    pending_by_target: HashMap<String, HashSet<String>>,
    pending_order: VecDeque<String>,
}

impl PlaceFeedDeletionTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_deleted(&self, event_id: &str) -> bool {
        self.deleted_ids.contains(&event_id.to_ascii_lowercase())
    }

    pub fn record_deleted(&mut self, event_id: &str) {
        let norm = event_id.to_ascii_lowercase();
        if self.deleted_ids.contains(&norm) {
            return;
        }
        while self.deleted_ids.len() >= PLACE_FEED_MAX_TRACKED_DELETIONS {
            if let Some(oldest) = self.deleted_order.pop_front() {
                self.deleted_ids.remove(&oldest);
            } else {
                break;
            }
        }
        self.deleted_ids.insert(norm.clone());
        self.deleted_order.push_back(norm);
    }

    pub fn record_pending_deletion(&mut self, target_id: &str, deleter_pubkey: &str) {
        let target = target_id.to_ascii_lowercase();
        let deleter = deleter_pubkey.to_ascii_lowercase();
        if self.deleted_ids.contains(&target) {
            return;
        }
        if let Some(set) = self.pending_by_target.get_mut(&target) {
            if set.len() < PLACE_FEED_MAX_PENDING_DELETERS_PER_TARGET || set.contains(&deleter) {
                set.insert(deleter);
            }
            return;
        }
        while self.pending_by_target.len() >= PLACE_FEED_MAX_TRACKED_DELETIONS {
            if let Some(oldest) = self.pending_order.pop_front() {
                self.pending_by_target.remove(&oldest);
            } else {
                break;
            }
        }
        let mut set = HashSet::new();
        set.insert(deleter);
        self.pending_by_target.insert(target.clone(), set);
        self.pending_order.push_back(target);
    }

    /// Checks whether `event_id` authored by `author_pubkey` is suppressed by either an
    /// existing tombstone or a matching author-scoped pending deletion. Consumes a matching
    /// pending deletion and promotes it to a permanent tombstone.
    pub fn consume_if_deleted(&mut self, event_id: &str, author_pubkey: &str) -> bool {
        let id = event_id.to_ascii_lowercase();
        if self.deleted_ids.contains(&id) {
            return true;
        }
        let author = author_pubkey.to_ascii_lowercase();
        let matches = self
            .pending_by_target
            .get(&id)
            .is_some_and(|deleters| deleters.contains(&author));
        if matches {
            self.pending_by_target.remove(&id);
            if let Some(pos) = self.pending_order.iter().position(|k| k == &id) {
                self.pending_order.remove(pos);
            }
            self.record_deleted(&id);
            return true;
        }
        false
    }

    pub fn clear(&mut self) {
        self.deleted_ids.clear();
        self.deleted_order.clear();
        self.pending_by_target.clear();
        self.pending_order.clear();
    }
}

// ---------------------------------------------------------------------------
// Nickname Sanitization, Engagement Scoring & Organizer
// ---------------------------------------------------------------------------

/// Strips ISO control chars/newlines, trims whitespace, and truncates safely on a Unicode
/// scalar boundary to at most `PLACE_FEED_MAX_NICKNAME_UTF8_BYTES` (32) UTF-8 bytes.
pub fn sanitize_place_feed_nickname(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !c.is_control() && c != '\n' && c != '\r')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= PLACE_FEED_MAX_NICKNAME_UTF8_BYTES {
        return Some(trimmed.to_owned());
    }
    let mut end = 0usize;
    for (idx, ch) in trimmed.char_indices() {
        let next = idx + ch.len_utf8();
        if next > PLACE_FEED_MAX_NICKNAME_UTF8_BYTES {
            break;
        }
        end = next;
    }
    let out = trimmed[..end].trim();
    (!out.is_empty()).then(|| out.to_owned())
}

/// Engagement score used by `PlaceFeedSort::Top`:
/// `reaction_count * 2 + reply_count * 3 + (2 if pow_difficulty >= 8 else 0)`.
pub fn place_feed_engagement_score(
    pow_difficulty: u32,
    reply_count: u32,
    reaction_count: u32,
) -> i64 {
    let pow_bonus: i64 = if pow_difficulty >= PLACE_FEED_VERIFIED_POW_THRESHOLD_BITS {
        2
    } else {
        0
    };
    i64::from(reaction_count) * 2 + i64::from(reply_count) * 3 + pow_bonus
}

fn contains_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    haystack.to_lowercase().contains(needle_lower)
}

/// Filters, searches, and deterministically orders Place Feed posts, returning the ordered
/// post IDs (matching Android & iOS `PlaceFeedOrganizer.organize`).
pub fn organize_place_feed_posts(
    posts: &[PlaceFeedPostSummary],
    sort: PlaceFeedSort,
    filter: PlaceFeedFilter,
    query: &str,
    blocked_pubkeys: &[String],
) -> Vec<String> {
    let trimmed_query = query.trim();
    let needle_lower = trimmed_query.to_lowercase();
    let normalized_blocked: HashSet<String> = blocked_pubkeys
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let mut filtered: Vec<&PlaceFeedPostSummary> = posts
        .iter()
        .filter(|post| {
            if !normalized_blocked.is_empty()
                && normalized_blocked.contains(&post.pubkey.to_ascii_lowercase())
            {
                return false;
            }
            match filter {
                PlaceFeedFilter::All => {}
                PlaceFeedFilter::LocalOnly => {
                    if post.is_teleported {
                        return false;
                    }
                }
                PlaceFeedFilter::VerifiedPow => {
                    if post.pow_difficulty < PLACE_FEED_VERIFIED_POW_THRESHOLD_BITS {
                        return false;
                    }
                }
                PlaceFeedFilter::Trusted => {
                    if !post.is_trusted {
                        return false;
                    }
                }
            }
            if !needle_lower.is_empty() {
                let short_author = post
                    .nickname
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("anon");
                let suffix: String = post
                    .pubkey
                    .chars()
                    .rev()
                    .take(4)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<String>()
                    .to_ascii_lowercase();
                let display_name = format!("{short_author}#{suffix}");
                let matches_content = contains_case_insensitive(&post.content, &needle_lower);
                let matches_author = contains_case_insensitive(short_author, &needle_lower)
                    || contains_case_insensitive(&display_name, &needle_lower);
                if !matches_content && !matches_author {
                    return false;
                }
            }
            true
        })
        .collect();

    match sort {
        PlaceFeedSort::Latest => {
            filtered.sort_by(|lhs, rhs| {
                rhs.is_urgent
                    .cmp(&lhs.is_urgent)
                    .then_with(|| rhs.created_at_secs.cmp(&lhs.created_at_secs))
                    .then_with(|| lhs.id.cmp(&rhs.id))
            });
        }
        PlaceFeedSort::Top => {
            filtered.sort_by(|lhs, rhs| {
                let lhs_score = place_feed_engagement_score(
                    lhs.pow_difficulty,
                    lhs.reply_count,
                    lhs.reaction_count,
                );
                let rhs_score = place_feed_engagement_score(
                    rhs.pow_difficulty,
                    rhs.reply_count,
                    rhs.reaction_count,
                );
                rhs.is_urgent
                    .cmp(&lhs.is_urgent)
                    .then_with(|| rhs_score.cmp(&lhs_score))
                    .then_with(|| rhs.created_at_secs.cmp(&lhs.created_at_secs))
                    .then_with(|| lhs.id.cmp(&rhs.id))
            });
        }
    }

    filtered.into_iter().map(|p| p.id.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_post(
        id: &str,
        created: i64,
        urgent: bool,
        pow: u32,
        replies: u32,
        reacts: u32,
    ) -> PlaceFeedPostSummary {
        PlaceFeedPostSummary {
            id: id.into(),
            pubkey: "a".repeat(64),
            content: format!("Note {id}"),
            created_at_secs: created,
            nickname: Some("maple".into()),
            is_urgent: urgent,
            pow_difficulty: pow,
            is_teleported: false,
            reply_count: replies,
            reaction_count: reacts,
            is_trusted: false,
        }
    }

    #[test]
    fn sanitize_nickname_strips_controls_and_truncates_utf8() {
        assert_eq!(
            sanitize_place_feed_nickname("  alice\n\t "),
            Some("alice".into())
        );
        assert_eq!(sanitize_place_feed_nickname("\r\n\u{0007}"), None);
        let emojis = "🌲".repeat(10);
        let sanitized = sanitize_place_feed_nickname(&emojis).unwrap();
        assert_eq!(sanitized.len(), 32);
        assert_eq!(sanitized.chars().count(), 8);
    }

    #[test]
    fn organize_latest_and_top_match_android_ios_rules() {
        let posts = vec![
            mk_post("b", 100, false, 0, 0, 0),
            mk_post("a", 200, false, 0, 0, 0),
            mk_post("c", 200, false, 0, 0, 0),
            mk_post("d", 50, true, 0, 0, 0),
        ];
        assert_eq!(
            organize_place_feed_posts(&posts, PlaceFeedSort::Latest, PlaceFeedFilter::All, "", &[]),
            vec!["d", "a", "c", "b"]
        );

        let top_posts = vec![
            mk_post("quiet", 300, false, 0, 0, 0),
            mk_post("reacted", 200, false, 0, 0, 2),
            mk_post("discussed", 100, false, 12, 1, 0),
        ];
        assert_eq!(
            organize_place_feed_posts(
                &top_posts,
                PlaceFeedSort::Top,
                PlaceFeedFilter::All,
                "",
                &[]
            ),
            vec!["discussed", "reacted", "quiet"]
        );
    }

    #[test]
    fn nip10_thread_reference_prefers_marked_and_ignores_mentions() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let c = "c".repeat(64);
        let marked = vec![
            vec!["e".into(), c.clone(), "".into(), "mention".into()],
            vec!["e".into(), a.clone(), "".into(), "root".into()],
            vec!["e".into(), b.clone(), "".into(), "reply".into()],
            vec!["p".into(), c.clone()],
        ];
        let r = parse_thread_reference(&marked).unwrap();
        assert_eq!(r.root_event_id, a);
        assert_eq!(r.reply_event_id.as_deref(), Some(b.as_str()));
        assert_eq!(r.reply_author_pubkey.as_deref(), Some(c.as_str()));

        let positional = vec![vec!["e".into(), a.clone()], vec!["e".into(), b.clone()]];
        let r2 = parse_thread_reference(&positional).unwrap();
        assert_eq!(r2.root_event_id, a);
        assert_eq!(r2.reply_event_id.as_deref(), Some(b.as_str()));

        assert!(
            parse_thread_reference(&[vec!["e".into(), c, "".into(), "mention".into()]]).is_none()
        );
    }

    #[test]
    fn expiration_values_are_times_even_when_unusual() {
        for (raw, expected) in [
            ("1800000000", Some(1_800_000_000)),
            (" 1800000000.9 ", Some(1_800_000_000)),
            ("0", Some(0)),
            ("-5", Some(-5)),
            ("-0.5", Some(-1)),
            ("1e300", Some(i64::MAX)),
            ("", None),
            ("soon", None),
            ("inf", None),
            ("NaN", None),
        ] {
            assert_eq!(parse_expiration_epoch_secs(raw), expected, "{raw}");
        }
    }

    #[test]
    fn nip25_reaction_normalization_and_target_parsing() {
        assert_eq!(normalize_reaction_content(""), Some("❤️".into()));
        assert_eq!(normalize_reaction_content("+"), Some("❤️".into()));
        assert_eq!(normalize_reaction_content("-"), None);
        assert_eq!(normalize_reaction_content("🔥"), Some("🔥".into()));
        assert_eq!(normalize_reaction_content(" 👍🏽 "), Some("👍🏽".into()));
        assert_eq!(normalize_reaction_content("🇺🇸"), Some("🇺🇸".into()));
        assert_eq!(normalize_reaction_content("1️⃣"), Some("1️⃣".into()));
        for arrow in ["↗️", "↩️", "▶️", "◀️", "⤴️", "▪️", "◻️", "Ⓜ️", "◾"]
        {
            assert_eq!(normalize_reaction_content(arrow), Some(arrow.into()));
        }
        for text in ["→", "∞", "■", "Ω", "↗️↗️"] {
            assert_eq!(normalize_reaction_content(text), None, "{text}");
        }
        assert_eq!(normalize_reaction_content("🔥🔥"), None);
        assert_eq!(normalize_reaction_content("hello"), None);
        assert_eq!(normalize_reaction_content("a"), None);

        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let ev = NostrEvent::new(
            "c".repeat(64),
            1_799_990_000,
            KIND_REACTION,
            vec![
                vec!["e".into(), "not-hex".into()],
                vec!["e".into(), a.clone()],
                vec!["e".into(), b],
            ],
            "🔥",
        );
        let target = parse_reaction_target(&ev).unwrap();
        assert_eq!(target.target_event_id, a);
        assert_eq!(target.emoji, "🔥");
    }

    #[test]
    fn nip92_imeta_rejects_ssrf_non_image_overlong_mime_and_unsafe_dims() {
        let h1 = "1".repeat(64);
        let h2 = "2".repeat(64);
        let h3 = "3".repeat(64);
        let tags = vec![
            vec![
                "imeta".into(),
                "url https://cdn.example.com/photo.jpg".into(),
                "m image/jpeg".into(),
                format!("x {h1}"),
                "size 12345".into(),
                "dim 800x600".into(),
            ],
            vec![
                "imeta".into(),
                "url https://127.0.0.1/secret.jpg".into(),
                "m image/jpeg".into(),
                format!("x {h2}"),
            ],
            vec![
                "imeta".into(),
                "url https://cdn.example.com/bad-dim.png".into(),
                "m image/png".into(),
                format!("x {h3}"),
                "dim 0x480".into(),
            ],
            vec![
                "imeta".into(),
                "url https://cdn.example.com/overlong.jpg".into(),
                format!("m image/{}", "x".repeat(60)),
                format!("x {}", "4".repeat(64)),
            ],
        ];
        let parsed = parse_media_attachments(&tags);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].url, "https://cdn.example.com/photo.jpg");
        assert_eq!(parsed[0].dimensions.as_deref(), Some("800x600"));
        assert_eq!(parsed[1].dimensions, None);
    }

    #[test]
    fn deletion_tracker_handles_out_of_order_author_scoped_deletions() {
        let mut tracker = PlaceFeedDeletionTracker::new();
        let target = "a".repeat(64);
        let author = "b".repeat(64);
        let impostor = "c".repeat(64);
        tracker.record_pending_deletion(&target, &author);
        assert!(!tracker.consume_if_deleted(&target, &impostor));
        assert!(tracker.consume_if_deleted(&target, &author));
        assert!(tracker.is_deleted(&target));
        assert!(tracker.consume_if_deleted(&target, &impostor));
    }
}
