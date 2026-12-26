//! Linear-time rich-text tokenizer (`@mention`, `#geohash`, `#hashtag`, safe `http(s)` URLs)
//! and public-channel mention/reply attention classifier.
//!
//! Replaces platform regexes (`URLDetector.urlRegex`, `Patterns.WEB_URL`, ad-hoc `@mention`
//! regexes) with a single zero-backtracking UTF-16-indexed engine shared across iOS and Android.

use bitchat_wire::{parse_reaction, parse_reply};
use icu_properties::props::GeneralCategory;
use icu_properties::CodePointMapData;
use url::Url;

use crate::nicknames::canonical_nickname;

/// Semantic category and normalized metadata of a rich-text token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RichTextTokenKind {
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

/// One non-overlapping rich-text span located by UTF-16 code unit offsets `[start_utf16, end_utf16)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichTextToken {
    pub kind: RichTextTokenKind,
    pub start_utf16: u32,
    pub end_utf16: u32,
    pub raw: String,
    pub normalized: String,
}

/// Notification attention classification for an inbound public mesh or geohash message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChannelAttention {
    None,
    Mention,
    Reply,
}

#[derive(Debug, Clone)]
struct ByteSpanToken {
    start_byte: usize,
    end_byte: usize,
    priority: u8, // higher wins: Mention(4) > Url(3) > Geohash(2) > Hashtag(1)
    kind: RichTextTokenKind,
    normalized: String,
}

const PRIO_HASHTAG: u8 = 1;
const PRIO_GEOHASH: u8 = 2;
const PRIO_URL: u8 = 3;
const PRIO_MENTION: u8 = 4;

/// Bytes [`scan_urls`] may spend on rejected URL candidates, on top of 4x the text length.
const URL_REJECTED_SCAN_BASE_BYTES: usize = 16 * 1024;

const GEOHASH_MIN_LEN: usize = 2;
const GEOHASH_MAX_LEN: usize = 12;

fn is_unicode_letter(c: char) -> bool {
    c.is_alphabetic()
}

fn is_unicode_mark(c: char) -> bool {
    let gc = CodePointMapData::<GeneralCategory>::new().get(c);
    matches!(
        gc,
        GeneralCategory::NonspacingMark
            | GeneralCategory::SpacingMark
            | GeneralCategory::EnclosingMark
    )
}

fn is_mention_starter(c: char) -> bool {
    (is_unicode_letter(c) || c.is_ascii_digit() || c == '_') && !is_unicode_mark(c)
}

fn is_mention_body_char(c: char) -> bool {
    is_unicode_letter(c) || is_unicode_mark(c) || c.is_ascii_digit() || c == '_'
}

fn is_geohash_byte(b: u8) -> bool {
    matches!(
        b.to_ascii_lowercase(),
        b'0'..=b'9' | b'b'..=b'h' | b'j' | b'k' | b'm' | b'n' | b'p'..=b'z'
    )
}

fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_url_whitespace(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '\u{00A0}' | '\u{1680}' | '\u{2000}'
                ..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
        )
}

fn is_domain_label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn match_http_scheme_prefix(bytes: &[u8]) -> Option<usize> {
    if bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"https://") {
        Some(8)
    } else if bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"http://") {
        Some(7)
    } else {
        None
    }
}

fn match_www_prefix(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4].eq_ignore_ascii_case(b"www.")
}

fn consume_url_end(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 128 {
            if b.is_ascii_whitespace() || matches!(b, b'<' | b'>' | b'"') {
                return i;
            }
            i += 1;
        } else {
            let Some(ch) = text[i..].chars().next() else {
                return i;
            };
            if is_url_whitespace(ch) {
                return i;
            }
            i += ch.len_utf8();
        }
    }
    i
}

/// Strips trailing sentence punctuation (`.,;:!?'"`) and unbalanced closing brackets (`)`, `]`, `}`)
/// while preserving balanced parentheses in URLs such as Wikipedia links.
fn trim_trailing_url_punctuation(slice: &str) -> &str {
    trim_trailing_punctuation(slice, |b| {
        matches!(b, b'.' | b',' | b';' | b':' | b'!' | b'?' | b'\'' | b'"')
    })
}

/// Strips trailing bytes accepted by `is_punctuation` plus unbalanced closing brackets.
///
/// Brackets are counted once up front, so the cost is linear in `slice.len()` however many
/// closing brackets trail it.
fn trim_trailing_punctuation(slice: &str, is_punctuation: impl Fn(u8) -> bool) -> &str {
    let bytes = slice.as_bytes();
    // Closing minus opening count for `()`, `[]`, `{}`.
    let mut excess = [0isize; 3];
    for &b in bytes {
        match b {
            b'(' => excess[0] -= 1,
            b')' => excess[0] += 1,
            b'[' => excess[1] -= 1,
            b']' => excess[1] += 1,
            b'{' => excess[2] -= 1,
            b'}' => excess[2] += 1,
            _ => {}
        }
    }
    let mut end = bytes.len();
    while end > 0 {
        let last = bytes[end - 1];
        let pair = match last {
            b')' => 0,
            b']' => 1,
            b'}' => 2,
            _ if is_punctuation(last) => {
                end -= 1;
                continue;
            }
            _ => break,
        };
        if excess[pair] <= 0 {
            break;
        }
        excess[pair] -= 1;
        end -= 1;
    }
    // Only ASCII bytes are stripped, so `end` is always a character boundary.
    &slice[..end]
}

fn validate_safe_http_url(display_raw: &str, needs_https_scheme: bool) -> Option<String> {
    if display_raw.is_empty() {
        return None;
    }
    let candidate = if needs_https_scheme {
        format!("https://{display_raw}")
    } else {
        display_raw.to_owned()
    };
    let parsed = Url::parse(&candidate).ok()?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    // Reject embedded credentials in bare/auto-detected links or missing/invalid host.
    let host = parsed.host_str()?;
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return None;
    }
    // Reject IP-less single labels (e.g. "http://localhost" is still ok ONLY for explicit scheme
    // if host has valid labels, wait: require valid RFC labels without leading/trailing '-').
    for label in host.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return None;
        }
    }
    // For implicit scheme (`www.` or bare domain), require a dot and >=2-char alphabetic TLD.
    if needs_https_scheme {
        let tld = host.rsplit('.').next()?;
        if !host.contains('.') || tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
    }
    Some(parsed.as_str().to_owned())
}

fn scan_mentions(text: &str, out: &mut Vec<ByteSpanToken>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'@' {
            i += 1;
            continue;
        }
        // Highlight lookbehind: reject `@` preceded by `[A-Za-z0-9_%+]` (allows `.` and `-`, e.g. `hello.@alice`).
        if i > 0 {
            let prev = bytes[i - 1];
            if prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'%' | b'+') {
                i += 1;
                continue;
            }
        }
        let body_start = i + 1;
        let Some(first_ch) = text[body_start..].chars().next() else {
            break;
        };
        if !is_mention_starter(first_ch) {
            i += 1;
            continue;
        }
        let mut cursor = body_start + first_ch.len_utf8();
        while let Some(ch) = text[cursor..].chars().next() {
            if is_mention_body_char(ch) {
                cursor += ch.len_utf8();
            } else {
                break;
            }
        }
        let base_end = cursor;
        let mut suffix: Option<String> = None;
        if cursor + 5 <= bytes.len() && bytes[cursor] == b'#' {
            let hex_slice = &bytes[cursor + 1..cursor + 5];
            if hex_slice.iter().all(|b| b.is_ascii_hexdigit()) {
                let after_hex = cursor + 5;
                let followed_by_mark = text[after_hex..]
                    .chars()
                    .next()
                    .is_some_and(is_unicode_mark);
                if !followed_by_mark {
                    suffix = Some(
                        std::str::from_utf8(hex_slice)
                            .unwrap_or_default()
                            .to_ascii_lowercase(),
                    );
                    cursor = after_hex;
                }
            }
        }
        let base = text[body_start..base_end].to_owned();
        let normalized = match &suffix {
            Some(s) => format!("@{}#{s}", canonical_nickname(&base)),
            None => format!("@{}", canonical_nickname(&base)),
        };
        out.push(ByteSpanToken {
            start_byte: i,
            end_byte: cursor,
            priority: PRIO_MENTION,
            kind: RichTextTokenKind::Mention { base, suffix },
            normalized,
        });
        i = cursor;
    }
}

fn scan_urls(text: &str, out: &mut Vec<ByteSpanToken>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut prev_char: Option<char> = None;
    // Bytes spent on candidates that turned out not to be URLs. One whitespace-free run can hold
    // many failing starts that each scan to its end; capping the total keeps the scan linear.
    let mut rejected_bytes = 0usize;
    let rejected_budget = text
        .len()
        .saturating_mul(4)
        .saturating_add(URL_REJECTED_SCAN_BASE_BYTES);

    while i < bytes.len() && rejected_bytes <= rejected_budget {
        let Some(ch) = text[i..].chars().next() else {
            break;
        };
        let ch_len = ch.len_utf8();

        let lookbehind_blocked = prev_char
            .is_some_and(|p| p.is_alphanumeric() || matches!(p, '_' | '@' | '.' | '-' | ':'));

        if !lookbehind_blocked {
            // 1. Explicit http:// or https:// (case-insensitive)
            if let Some(prefix_len) = match_http_scheme_prefix(&bytes[i..]) {
                let raw_end = consume_url_end(text, i + prefix_len);
                if raw_end > i + prefix_len {
                    let trimmed = trim_trailing_url_punctuation(&text[i..raw_end]);
                    if trimmed.len() > prefix_len {
                        if let Some(open_url) = validate_safe_http_url(trimmed, false) {
                            let end = i + trimmed.len();
                            out.push(ByteSpanToken {
                                start_byte: i,
                                end_byte: end,
                                priority: PRIO_URL,
                                kind: RichTextTokenKind::Url {
                                    display_text: trimmed.to_owned(),
                                    open_url: open_url.clone(),
                                },
                                normalized: open_url,
                            });
                            prev_char = trimmed.chars().next_back();
                            i = end;
                            continue;
                        }
                    }
                    rejected_bytes = rejected_bytes.saturating_add(raw_end - i);
                }
            }

            // 2. www.<domain>
            if match_www_prefix(&bytes[i..]) {
                let raw_end = consume_url_end(text, i + 4);
                if raw_end > i + 4 {
                    let trimmed = trim_trailing_url_punctuation(&text[i..raw_end]);
                    if trimmed.len() > 4 && !trimmed.contains('@') {
                        if let Some(open_url) = validate_safe_http_url(trimmed, true) {
                            let end = i + trimmed.len();
                            out.push(ByteSpanToken {
                                start_byte: i,
                                end_byte: end,
                                priority: PRIO_URL,
                                kind: RichTextTokenKind::Url {
                                    display_text: trimmed.to_owned(),
                                    open_url: open_url.clone(),
                                },
                                normalized: open_url,
                            });
                            prev_char = trimmed.chars().next_back();
                            i = end;
                            continue;
                        }
                    }
                    rejected_bytes = rejected_bytes.saturating_add(raw_end - i);
                }
            }

            // 3. Bare domain: label(.label)+ with >=2-letter TLD, optional /path
            if is_domain_label_byte(bytes[i]) {
                if let Some(raw_end) = match_bare_domain_span(text, i) {
                    let trimmed = trim_trailing_url_punctuation(&text[i..raw_end]);
                    // Never match emails (`user@domain.com` or `a.b@c.com`).
                    let followed_by_at = bytes.get(i + trimmed.len()).is_some_and(|&b| b == b'@');
                    if !followed_by_at && !trimmed.contains('@') {
                        if let Some(open_url) = validate_safe_http_url(trimmed, true) {
                            let end = i + trimmed.len();
                            out.push(ByteSpanToken {
                                start_byte: i,
                                end_byte: end,
                                priority: PRIO_URL,
                                kind: RichTextTokenKind::Url {
                                    display_text: trimmed.to_owned(),
                                    open_url: open_url.clone(),
                                },
                                normalized: open_url,
                            });
                            prev_char = trimmed.chars().next_back();
                            i = end;
                            continue;
                        }
                    }
                    rejected_bytes = rejected_bytes.saturating_add(raw_end - i);
                }
            }
        }

        prev_char = Some(ch);
        i += ch_len;
    }
}

fn match_bare_domain_span(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut pos = start;
    let mut labels = 0usize;
    let mut last_label_start;
    loop {
        let label_start = pos;
        while pos < bytes.len() && is_domain_label_byte(bytes[pos]) {
            pos += 1;
        }
        if pos == label_start {
            return None;
        }
        last_label_start = label_start;
        labels += 1;
        if pos + 1 < bytes.len() && bytes[pos] == b'.' && is_domain_label_byte(bytes[pos + 1]) {
            pos += 1;
        } else {
            break;
        }
    }
    if labels < 2 {
        return None;
    }
    let tld = &bytes[last_label_start..pos];
    if tld.len() < 2 || !tld.iter().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    // Reject immediately following word char or '@' (e.g., email address or `foo.bar_baz`).
    if let Some(&next) = bytes.get(pos) {
        if next == b'@' || next == b'_' || next.is_ascii_alphanumeric() {
            return None;
        }
        if next == b'/' || next == b'?' || next == b'#' {
            return Some(consume_url_end(text, pos));
        }
    }
    Some(pos)
}

fn scan_geohashes_and_hashtags(text: &str, out: &mut Vec<ByteSpanToken>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'#' {
            i += 1;
            continue;
        }
        let prev_ok = i == 0
            || text[..i].chars().next_back().is_none_or(|ch| {
                ch != '#'
                    && !ch.is_ascii_alphanumeric()
                    && ch != '_'
                    && !is_unicode_letter(ch)
                    && !is_unicode_mark(ch)
            });
        if !prev_ok {
            i += 1;
            continue;
        }
        let mut cursor = i + 1;
        while cursor < bytes.len() && is_ascii_word_byte(bytes[cursor]) {
            cursor += 1;
        }
        let next_is_word = text[cursor..]
            .chars()
            .next()
            .is_some_and(|ch| is_unicode_letter(ch) || is_unicode_mark(ch));
        if next_is_word {
            i = cursor;
            continue;
        }
        let token_len = cursor - (i + 1);
        if token_len == 0 {
            i += 1;
            continue;
        }
        let token_bytes = &bytes[i + 1..cursor];
        let is_geohash = (GEOHASH_MIN_LEN..=GEOHASH_MAX_LEN).contains(&token_len)
            && token_bytes.iter().all(|&b| is_geohash_byte(b));
        let token_str = &text[i + 1..cursor];
        if is_geohash {
            let lower = token_str.to_ascii_lowercase();
            out.push(ByteSpanToken {
                start_byte: i,
                end_byte: cursor,
                priority: PRIO_GEOHASH,
                kind: RichTextTokenKind::Geohash {
                    geohash: lower.clone(),
                },
                normalized: format!("#{lower}"),
            });
        } else {
            out.push(ByteSpanToken {
                start_byte: i,
                end_byte: cursor,
                priority: PRIO_HASHTAG,
                kind: RichTextTokenKind::Hashtag {
                    tag: token_str.to_owned(),
                },
                normalized: format!("#{}", token_str.to_ascii_lowercase()),
            });
        }
        i = cursor;
    }
}

/// Converts byte offsets in `text` to UTF-16 code unit offsets in a single linear pass.
fn resolve_utf16_tokens(text: &str, mut spans: Vec<ByteSpanToken>) -> Vec<RichTextToken> {
    if spans.is_empty() {
        return Vec::new();
    }
    // Sort by priority desc, then start asc, then longer span first, and greedily pick non-overlapping.
    bitchat_wire::compact_sort_unstable_by(&mut spans, |a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.start_byte.cmp(&b.start_byte))
            .then_with(|| b.end_byte.cmp(&a.end_byte))
    });
    let mut accepted: Vec<ByteSpanToken> = Vec::with_capacity(spans.len());
    for cand in spans {
        // `accepted` stays sorted and non-overlapping, so only its two neighbours can overlap.
        let pos = accepted.partition_point(|a| a.start_byte < cand.start_byte);
        let overlaps = (pos > 0 && accepted[pos - 1].end_byte > cand.start_byte)
            || accepted
                .get(pos)
                .is_some_and(|next| next.start_byte < cand.end_byte);
        if !overlaps {
            accepted.insert(pos, cand);
        }
    }

    // Single linear UTF-16 offset sweep over `text`.
    let mut out = Vec::with_capacity(accepted.len());
    let mut byte_cursor = 0usize;
    let mut utf16_cursor = 0u32;

    let advance_to = |target_byte: usize, byte_pos: &mut usize, utf16_pos: &mut u32| {
        if target_byte > *byte_pos {
            let delta: u32 = text[*byte_pos..target_byte]
                .chars()
                .map(|c| c.len_utf16() as u32)
                .sum();
            *utf16_pos = utf16_pos.saturating_add(delta);
            *byte_pos = target_byte;
        }
    };

    for tok in accepted {
        advance_to(tok.start_byte, &mut byte_cursor, &mut utf16_cursor);
        let start_utf16 = utf16_cursor;
        advance_to(tok.end_byte, &mut byte_cursor, &mut utf16_cursor);
        let end_utf16 = utf16_cursor;
        out.push(RichTextToken {
            kind: tok.kind,
            start_utf16,
            end_utf16,
            raw: text[tok.start_byte..tok.end_byte].to_owned(),
            normalized: tok.normalized,
        });
    }
    out
}

/// Tokenizes `text` into non-overlapping rich-text spans (`Mention > Url > Geohash > Hashtag`)
/// with exact UTF-16 code unit offsets.
pub fn tokenize_rich_text(text: &str) -> Vec<RichTextToken> {
    if text.is_empty() || !text.bytes().any(|b| matches!(b, b'@' | b'#' | b'.' | b':')) {
        return Vec::new();
    }
    let mut url_spans = Vec::new();
    if text.as_bytes().contains(&b'.') || text.as_bytes().contains(&b':') {
        scan_urls(text, &mut url_spans);
    }
    let mut spans = Vec::new();
    if text.as_bytes().contains(&b'@') {
        let mut mention_spans = Vec::new();
        scan_mentions(text, &mut mention_spans);
        // Never let a `/@handle` inside a valid URL (e.g. `https://youtube.com/@alice`) evict
        // the enclosing URL token or leak embedded `#geohash` fragments.
        for m in mention_spans {
            let inside_url = url_spans
                .iter()
                .any(|u| u.start_byte < m.start_byte && m.end_byte <= u.end_byte);
            if !inside_url {
                spans.push(m);
            }
        }
    }
    spans.extend(url_spans);
    if text.as_bytes().contains(&b'#') {
        scan_geohashes_and_hashtags(text, &mut spans);
    }
    resolve_utf16_tokens(text, spans)
}

/// Extracts only validated safe `http(s)` URL tokens from `text`.
pub fn extract_safe_urls(text: &str) -> Vec<RichTextToken> {
    if text.is_empty() || (!text.as_bytes().contains(&b'.') && !text.as_bytes().contains(&b':')) {
        return Vec::new();
    }
    let mut spans = Vec::new();
    scan_urls(text, &mut spans);
    resolve_utf16_tokens(text, spans)
}

/// Extracts only standalone `#geohash` tokens (excluding geohashes embedded inside `@mentions` or URLs).
pub fn find_standalone_geohashes(text: &str) -> Vec<RichTextToken> {
    if text.is_empty() || !text.as_bytes().contains(&b'#') {
        return Vec::new();
    }
    tokenize_rich_text(text)
        .into_iter()
        .filter(|t| matches!(t.kind, RichTextTokenKind::Geohash { .. }))
        .collect()
}

fn matches_reply_identity(
    candidate: &str,
    my_canonical_nick: &str,
    my_suffix: Option<&str>,
) -> bool {
    let cleaned = candidate
        .trim()
        .strip_prefix('@')
        .unwrap_or(candidate.trim())
        .trim();
    if cleaned.is_empty() {
        return false;
    }
    if let Some(hash_idx) = cleaned.rfind('#') {
        if hash_idx > 0 {
            let name = &cleaned[..hash_idx];
            let suffix = &cleaned[hash_idx + 1..];
            if suffix.len() == 4
                && suffix.bytes().all(|b| b.is_ascii_hexdigit())
                && canonical_nickname(name) == my_canonical_nick
                && my_suffix.is_none_or(|s| suffix.eq_ignore_ascii_case(s))
            {
                return true;
            }
        }
    }
    canonical_nickname(cleaned) == my_canonical_nick
}

fn is_strict_mention_word_char(c: char) -> bool {
    is_unicode_letter(c) || is_unicode_mark(c) || c.is_ascii_digit() || c == '_'
}

/// Classifies whether an inbound public mesh or geohash message warrants a mention or reply alert
/// for the local user.
///
/// - Reaction control messages (`[react:...]`) always return [`ChannelAttention::None`].
/// - Checks quoted-reply header sender first (`> @sender: ...`) using NFC case-insensitive matching.
/// - Scans reply body (or full text) for `@name` / `@name#xxxx` with strict word boundaries
///   (`(?<![\p{L}0-9_])@([\p{L}0-9_]+)(?:#([0-9a-fA-F]{4}))?(?![\p{L}0-9_-])`).
pub fn classify_channel_attention(
    content: &str,
    my_nickname: &str,
    my_pubkey_suffix: Option<&str>,
) -> ChannelAttention {
    if parse_reaction(content).is_some() {
        return ChannelAttention::None;
    }
    let trimmed_nick = my_nickname.trim();
    if trimmed_nick.is_empty() {
        return ChannelAttention::None;
    }
    let my_canonical = canonical_nickname(trimmed_nick);

    let normalized_suffix: Option<String> = my_pubkey_suffix.and_then(|s| {
        let t = s.trim();
        let chars: Vec<char> = t.chars().collect();
        if chars.len() >= 4 {
            Some(
                chars[chars.len() - 4..]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase(),
            )
        } else {
            None
        }
    });

    let parsed_reply = parse_reply(content);
    if let Some(ref reply) = parsed_reply {
        if matches_reply_identity(
            &reply.quoted_sender,
            &my_canonical,
            normalized_suffix.as_deref(),
        ) {
            return ChannelAttention::Reply;
        }
    }

    let body = parsed_reply.as_ref().map_or(content, |r| r.body.as_str());
    if !body.as_bytes().contains(&b'@') {
        return ChannelAttention::None;
    }

    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'@' {
            i += 1;
            continue;
        }
        // Strict lookbehind: `(?<![\p{L}0-9_])`
        if i > 0 {
            if let Some(prev_ch) = body[..i].chars().next_back() {
                if is_strict_mention_word_char(prev_ch) {
                    i += 1;
                    continue;
                }
            }
        }
        let body_start = i + 1;
        let mut cursor = body_start;
        while let Some(ch) = body[cursor..].chars().next() {
            if is_strict_mention_word_char(ch) {
                cursor += ch.len_utf8();
            } else {
                break;
            }
        }
        if cursor == body_start {
            i += 1;
            continue;
        }
        let name = &body[body_start..cursor];
        let mut suffix: Option<&str> = None;
        if cursor + 5 <= bytes.len()
            && bytes[cursor] == b'#'
            && bytes[cursor + 1..cursor + 5]
                .iter()
                .all(|b| b.is_ascii_hexdigit())
        {
            suffix = Some(&body[cursor + 1..cursor + 5]);
            cursor += 5;
        }
        // Strict lookahead: `(?![\p{L}0-9_-])`
        let lookahead_blocked = body[cursor..]
            .chars()
            .next()
            .is_some_and(|c| is_strict_mention_word_char(c) || c == '-');
        if !lookahead_blocked && canonical_nickname(name) == my_canonical {
            let suffix_ok = match (suffix, normalized_suffix.as_deref()) {
                (Some(s), Some(mine)) => s.eq_ignore_ascii_case(mine),
                _ => true,
            };
            if suffix_ok {
                return ChannelAttention::Mention;
            }
        }
        i = cursor;
    }

    ChannelAttention::None
}

// ---------------------------------------------------------------------------
// Lightning Bolt11 / LNURL / `lightning:` Extraction & URI Normalization
// ---------------------------------------------------------------------------

pub const LIGHTNING_MAX_TOKENS_PER_MESSAGE: usize = 3;
const LIGHTNING_MIN_BECH32_LEN: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LightningTokenKind {
    LightningUri,
    Bolt11,
    Lnurl,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightningToken {
    pub kind: LightningTokenKind,
    pub raw: String,
    pub normalized_uri: String,
    pub start_utf16: u32,
    pub end_utf16: u32,
}

fn is_bech32_data_byte(b: u8) -> bool {
    matches!(
        b.to_ascii_lowercase(),
        b'0' | b'2'..=b'9'
            | b'a'
            | b'c'..=b'h'
            | b'j'..=b'n'
            | b'p'..=b'z'
    )
}

fn trim_balanced_trailing_delims(raw: &str) -> &str {
    trim_trailing_punctuation(raw, |b| {
        matches!(
            b,
            b'.' | b',' | b';' | b':' | b'!' | b'?' | b'\'' | b'"' | b'`' | b'>'
        )
    })
}

fn classify_lightning_body(body: &str) -> Option<(LightningTokenKind, String)> {
    let lower = body.to_ascii_lowercase();
    if lower.len() < LIGHTNING_MIN_BECH32_LEN {
        return None;
    }
    if let Some(data) = lower.strip_prefix("lnurl1") {
        if data.len() >= 14 && data.bytes().all(is_bech32_data_byte) {
            return Some((LightningTokenKind::Lnurl, lower));
        }
        return None;
    }
    if lower.starts_with("lnbcrt") || lower.starts_with("lnbc") || lower.starts_with("lntb") {
        let sep = lower.rfind('1')?;
        let hrp = &lower[..sep];
        let data = &lower[sep + 1..];
        if hrp.len() >= 4
            && hrp.bytes().all(|b| b.is_ascii_alphanumeric())
            && data.len() >= 14
            && data.bytes().all(is_bech32_data_byte)
        {
            return Some((LightningTokenKind::Bolt11, lower));
        }
    }
    None
}

/// Normalizes a `lightning:` URI, bare Bolt11 invoice (`lnbc`/`lntb`/`lnbcrt`), or bare LNURL
/// (`lnurl1`) into a canonical `lightning:<lowercase>` URI.
pub fn normalize_lightning_uri(raw: &str) -> Option<String> {
    let trimmed = trim_balanced_trailing_delims(raw.trim());
    let body =
        if trimmed.len() >= 10 && trimmed.as_bytes()[..10].eq_ignore_ascii_case(b"lightning:") {
            &trimmed[10..]
        } else {
            trimmed
        };
    let (_, normalized_body) = classify_lightning_body(body)?;
    Some(format!("lightning:{normalized_body}"))
}

/// Extracts up to `LIGHTNING_MAX_TOKENS_PER_MESSAGE (3)` non-overlapping Lightning tokens
/// (`lightning:`, bare Bolt11, bare LNURL) respecting precedence `mention > lightning/url > bare`.
pub fn extract_lightning_tokens(text: &str) -> Vec<LightningToken> {
    if text.len() < LIGHTNING_MIN_BECH32_LEN {
        return Vec::new();
    }
    // Collect UTF-16 ranges claimed by higher-precedence `@mention` and `http(s)` URL tokens.
    let existing_tokens = tokenize_rich_text(text);
    let claimed_ranges: Vec<(u32, u32)> = existing_tokens
        .iter()
        .filter(|t| {
            matches!(
                t.kind,
                RichTextTokenKind::Mention { .. } | RichTextTokenKind::Url { .. }
            )
        })
        .map(|t| (t.start_utf16, t.end_utf16))
        .collect();

    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    let mut utf16_pos = 0u32;

    while idx < text.len() && out.len() < LIGHTNING_MAX_TOKENS_PER_MESSAGE {
        let ch = text[idx..].chars().next().unwrap();
        if is_url_whitespace(ch) || matches!(ch, '(' | '[' | '{' | '<' | '"' | '\'' | '`') {
            idx += ch.len_utf8();
            utf16_pos += ch.len_utf16() as u32;
            continue;
        }
        // Check token start boundary (previous char must be start or whitespace/opening delimiter).
        let boundary_ok = idx == 0
            || text[..idx].chars().next_back().is_some_and(|p| {
                is_url_whitespace(p) || matches!(p, '(' | '[' | '{' | '<' | '"' | '\'' | '`')
            });
        if !boundary_ok {
            idx += ch.len_utf8();
            utf16_pos += ch.len_utf16() as u32;
            continue;
        }

        // Advance to end of whitespace-delimited run.
        let run_start = idx;
        let run_start_u16 = utf16_pos;
        let mut run_end = idx;
        while run_end < bytes.len() {
            let c = text[run_end..].chars().next().unwrap();
            if is_url_whitespace(c) {
                break;
            }
            run_end += c.len_utf8();
        }
        let candidate = trim_balanced_trailing_delims(&text[run_start..run_end]);
        let cand_u16_len = candidate.encode_utf16().count() as u32;
        let cand_end_u16 = run_start_u16 + cand_u16_len;

        // `claimed_ranges` is sorted and non-overlapping: check the first one ending after the run starts.
        let next_claimed = claimed_ranges.partition_point(|&(_, e)| e <= run_start_u16);
        let overlaps_higher = claimed_ranges
            .get(next_claimed)
            .is_some_and(|&(s, _)| cand_end_u16 > s);

        if !overlaps_higher && !candidate.is_empty() {
            let parsed = if candidate.len() >= 10
                && candidate.as_bytes()[..10].eq_ignore_ascii_case(b"lightning:")
            {
                classify_lightning_body(&candidate[10..]).map(|(_, body)| {
                    (
                        LightningTokenKind::LightningUri,
                        format!("lightning:{body}"),
                    )
                })
            } else {
                classify_lightning_body(candidate)
                    .map(|(kind, body)| (kind, format!("lightning:{body}")))
            };
            if let Some((kind, normalized_uri)) = parsed {
                out.push(LightningToken {
                    kind,
                    raw: candidate.to_owned(),
                    normalized_uri,
                    start_utf16: run_start_u16,
                    end_utf16: cand_end_u16,
                });
            }
        }

        for c in text[run_start..run_end].chars() {
            utf16_pos += c.len_utf16() as u32;
        }
        idx = run_end;
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizer_precedence_utf16_offsets_and_safe_urls() {
        // Emoji before tokens verifies UTF-16 surrogate pair indexing (`🔥` = 2 UTF-16 units).
        let text =
            "🔥 hello.@alice#a1B2 check HTTPS://Example.COM/wiki_(test). and #9q8yy #bitchat!";
        let tokens = tokenize_rich_text(text);
        assert_eq!(tokens.len(), 4);

        assert_eq!(tokens[0].raw, "@alice#a1B2");
        assert_eq!(tokens[0].start_utf16, 9); // "🔥 hello." = 2 + 7 = 9 UTF-16 units
        assert_eq!(tokens[0].end_utf16, 20);
        assert_eq!(
            tokens[0].kind,
            RichTextTokenKind::Mention {
                base: "alice".into(),
                suffix: Some("a1b2".into()),
            }
        );

        assert_eq!(tokens[1].raw, "HTTPS://Example.COM/wiki_(test)");
        assert_eq!(
            tokens[1].kind,
            RichTextTokenKind::Url {
                display_text: "HTTPS://Example.COM/wiki_(test)".into(),
                open_url: "https://example.com/wiki_(test)".into(),
            }
        );

        assert_eq!(tokens[2].raw, "#9q8yy");
        assert_eq!(
            tokens[2].kind,
            RichTextTokenKind::Geohash {
                geohash: "9q8yy".into()
            }
        );

        assert_eq!(tokens[3].raw, "#bitchat");
        assert_eq!(
            tokens[3].kind,
            RichTextTokenKind::Hashtag {
                tag: "bitchat".into()
            }
        );
    }

    #[test]
    fn url_scanner_rejects_dangerous_schemes_emails_and_is_linear_on_adversarial_input() {
        assert!(
            extract_safe_urls("javascript:alert(1) file:///etc/passwd data:text/html,hi")
                .is_empty()
        );
        assert!(extract_safe_urls("contact alice@example.com for details").is_empty());
        assert!(extract_safe_urls("bad host -foo.com or foo-.com").is_empty());

        let bare = extract_safe_urls("visit (www.bitchat.org/docs) or example.org!");
        assert_eq!(bare.len(), 2);
        assert_eq!(bare[0].raw, "www.bitchat.org/docs");
        assert_eq!(bare[0].normalized, "https://www.bitchat.org/docs");
        assert_eq!(bare[1].raw, "example.org");
        assert_eq!(bare[1].normalized, "https://example.org/");

        // Adversarial ReDoS input that would stall backtracking regexes finishes instantaneously.
        let evil = format!("https://example.com/{}", "(".repeat(2_000));
        let found = extract_safe_urls(&evil);
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn channel_attention_ignores_reactions_and_distinguishes_reply_vs_mention() {
        assert_eq!(
            classify_channel_attention("[react:deadbeef:👍]", "alice", Some("1234")),
            ChannelAttention::None
        );
        assert_eq!(
            classify_channel_attention("> @alice#1234: hi\nsure thing", "Alice", Some("abcd1234")),
            ChannelAttention::Reply
        );
        assert_eq!(
            classify_channel_attention("> @bob: hi\ncc @alice!", "alice", Some("1234")),
            ChannelAttention::Mention
        );
        // Suffix mismatch -> None
        assert_eq!(
            classify_channel_attention("hey @alice#9999", "alice", Some("1234")),
            ChannelAttention::None
        );
        // Hyphenated word after @alice -> blocked by lookahead
        assert_eq!(
            classify_channel_attention("hey @alice-bot", "alice", None),
            ChannelAttention::None
        );
        // Email -> blocked by lookbehind
        assert_eq!(
            classify_channel_attention("mail bob@alice.org", "alice", None),
            ChannelAttention::None
        );
    }

    /// The trimming rule written directly from its definition: recount brackets at every step.
    fn trim_by_recounting(slice: &str, punctuation: &str) -> usize {
        let mut s = slice;
        while let Some(last) = s.chars().next_back() {
            let strip = match last {
                ')' => s.matches(')').count() > s.matches('(').count(),
                ']' => s.matches(']').count() > s.matches('[').count(),
                '}' => s.matches('}').count() > s.matches('{').count(),
                c => punctuation.contains(c),
            };
            if !strip {
                break;
            }
            s = &s[..s.len() - last.len_utf8()];
        }
        s.len()
    }

    proptest::proptest! {
        #[test]
        fn trimming_matches_recounting(s in "[()\\[\\]{}.,>`a\u{e9}]{0,40}") {
            proptest::prop_assert_eq!(
                trim_trailing_url_punctuation(&s).len(),
                trim_by_recounting(&s, ".,;:!?'\"")
            );
            proptest::prop_assert_eq!(
                trim_balanced_trailing_delims(&s).len(),
                trim_by_recounting(&s, ".,;:!?'\"`>")
            );
        }

        #[test]
        fn overlap_resolution_matches_pairwise_comparison(
            raw in proptest::collection::vec((0usize..60, 1usize..12, 1u8..5), 0..30)
        ) {
            let text = "x".repeat(80);
            let spans: Vec<ByteSpanToken> = raw
                .iter()
                .map(|&(start, len, priority)| ByteSpanToken {
                    start_byte: start,
                    end_byte: start + len,
                    priority,
                    kind: RichTextTokenKind::Hashtag { tag: String::new() },
                    normalized: String::new(),
                })
                .collect();
            let mut order: Vec<(usize, usize, u8)> =
                raw.iter().map(|&(s, l, p)| (s, s + l, p)).collect();
            order.sort_by_key(|&(s, e, p)| (std::cmp::Reverse(p), s, std::cmp::Reverse(e)));
            let mut expected: Vec<(u32, u32)> = Vec::new();
            for (s, e, _) in order {
                let (s, e) = (s as u32, e as u32);
                if !expected.iter().any(|&(a, b)| s < b && e > a) {
                    expected.push((s, e));
                }
            }
            expected.sort_unstable();
            let got: Vec<(u32, u32)> = resolve_utf16_tokens(&text, spans)
                .iter()
                .map(|t| (t.start_utf16, t.end_utf16))
                .collect();
            proptest::prop_assert_eq!(got, expected);
        }
    }

    #[test]
    fn hostile_text_is_tokenized_in_linear_time() {
        // Quadratic scanning takes minutes on these; linear scanning takes milliseconds.
        let n = 20_000;
        let started = std::time::Instant::now();
        for text in [
            format!("{}{}", "/http://%".repeat(n), ")".repeat(9 * n)),
            format!("{}@", "/www.a_b".repeat(n)),
            format!("{}@", "/a.bb/".repeat(n)),
            format!("https://a.bb/{}", "]".repeat(9 * n)),
            "#a ".repeat(3 * n),
        ] {
            tokenize_rich_text(&text);
            extract_lightning_tokens(&text);
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_link_after_a_few_rejected_candidates_is_still_found() {
        let text = format!("{} https://example.com/a", "/http://%".repeat(50));
        let found = extract_safe_urls(&text);
        assert_eq!(found.last().unwrap().raw, "https://example.com/a");
    }
}
