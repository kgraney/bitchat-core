//! Cross-platform peer nickname cleaning, NFC canonicalization, ambiguity-safe
//! disambiguation, group member selector parsing, and grapheme-safe truncation.

use std::collections::{HashMap, HashSet};

use icu_normalizer::ComposingNormalizer;
use icu_properties::props::GeneralCategory;
use icu_properties::CodePointMapData;
use unicode_segmentation::UnicodeSegmentation;

use crate::commands::split_nickname_suffix;

/// Identity suffix strategy used when two peers share a canonical base nickname.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NicknameSuffixMode {
    /// Mesh peers use the first 4 characters of their short peer ID (`#abcd`).
    MeshPrefix4,
    /// Geohash / Nostr peers use the last 4 characters of their pubkey hex (`#abcd`).
    GeohashSuffix4,
}

/// Result of resolving a nickname or `@name#suffix` against a set of known peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NicknameResolution {
    Unique(String),
    None,
    Ambiguous,
}

/// Parsed group member selector (`name` or `name#<4..=64 hex>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberSelector {
    pub base_name: String,
    pub hex_suffix: Option<String>,
}

/// Candidate member entry for [`resolve_member_selector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberCandidate {
    pub id: String,
    pub nickname: String,
    pub fingerprint_hex: String,
}

/// Outcome of resolving a [`MemberSelector`] against group members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberSelectionResult {
    Unique(String),
    None,
    /// Multiple members matched; `disambiguators` lists `@{nickname}#{last8}` suggestions.
    Ambiguous {
        disambiguators: Vec<String>,
    },
}

/// A `(peer_id_or_pubkey, display_name)` pair for batch disambiguation or resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPeerEntry {
    pub id: String,
    pub nickname: String,
}

fn is_visible_scalar(c: char) -> bool {
    if c.is_whitespace() {
        return false;
    }
    let gc = CodePointMapData::<GeneralCategory>::new().get(c);
    !matches!(
        gc,
        GeneralCategory::SpaceSeparator
            | GeneralCategory::LineSeparator
            | GeneralCategory::ParagraphSeparator
            | GeneralCategory::Control
            | GeneralCategory::Format
    )
}

/// Trims surrounding whitespace and returns `Some(trimmed)` iff at least one visible Unicode
/// scalar remains (excluding whitespace, space/line/paragraph separators, control chars, and
/// `Cf` format characters like ZWJ/RLM/LRO). Internal ZWJ/RLM inside visible names are preserved.
pub fn clean_peer_nickname(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.chars().any(is_visible_scalar) {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

/// Returns the cleaned nickname or `"anon" + first 4 chars of peer_id` when blank/invisible.
pub fn peer_nickname_or_anonymous(raw: Option<&str>, peer_id: &str) -> String {
    if let Some(cleaned) = clean_peer_nickname(raw) {
        return cleaned;
    }
    let prefix: String = peer_id.chars().take(4).collect();
    format!("anon{prefix}")
}

/// Canonical double-NFC case-folded form used for cross-platform nickname equality and
/// collision detection (identical across NFD iOS and NFC Android strings).
pub fn canonical_nickname(name: &str) -> String {
    let nfc = ComposingNormalizer::new_nfc();
    let first = nfc.normalize(name.trim());
    let lowered = first.to_lowercase();
    nfc.normalize(&lowered).into_owned()
}

/// Canonical form of a nickname with any trailing `#xxxx` 4-hex disambiguator removed first.
pub fn canonical_nickname_base(name: &str) -> String {
    let (base, _) = split_nickname_suffix(name.trim());
    canonical_nickname(base)
}

/// Computes the set of canonical base names that appear more than once across `display_names`.
pub fn duplicate_base_names(display_names: &[String]) -> HashSet<String> {
    let mut counts: HashMap<String, usize> = HashMap::with_capacity(display_names.len());
    for name in display_names {
        let base = canonical_nickname_base(name);
        if !base.is_empty() {
            *counts.entry(base).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .filter_map(|(name, count)| (count > 1).then_some(name))
        .collect()
}

/// Extracts the 4-character lowercase identity suffix for `peer_id` under `mode`.
pub fn identity_suffix_4(peer_id: &str, mode: NicknameSuffixMode) -> String {
    let lower = peer_id.trim().to_ascii_lowercase();
    match mode {
        NicknameSuffixMode::MeshPrefix4 => lower.chars().take(4).collect(),
        NicknameSuffixMode::GeohashSuffix4 => {
            let chars: Vec<char> = lower.chars().collect();
            let start = chars.len().saturating_sub(4);
            chars[start..].iter().collect()
        }
    }
}

/// Strips any self-claimed `#xxxx` suffix from `raw_nickname` and appends the identity-derived
/// `#xxxx` suffix iff the canonical base name is present in `duplicate_bases`.
pub fn disambiguated_display_name(
    peer_id: &str,
    raw_nickname: &str,
    duplicate_bases: &HashSet<String>,
    mode: NicknameSuffixMode,
) -> String {
    let trimmed = raw_nickname.trim();
    let (base, _) = split_nickname_suffix(trimmed);
    let canonical = canonical_nickname(base);
    if !canonical.is_empty() && duplicate_bases.contains(&canonical) {
        let suffix = identity_suffix_4(peer_id, mode);
        if !suffix.is_empty() {
            return format!("{base}#{suffix}");
        }
    }
    base.to_owned()
}

/// Resolves a target nickname (optionally `@`-prefixed and/or `#xxxx`-suffixed) against `peers`.
///
/// - Never lets a peer impersonate another by putting `#abcd` inside their own nickname: suffixes
///   are matched against the peer's true identity suffix (`MeshPrefix4` or `GeohashSuffix4`).
/// - Returns `NicknameResolution::Ambiguous` when multiple peers match so callers fail closed
///   instead of messaging/blocking the wrong peer.
pub fn resolve_peer_id_for_nickname(
    query: &str,
    peers: &[NamedPeerEntry],
    mode: NicknameSuffixMode,
) -> NicknameResolution {
    let cleaned = query
        .trim()
        .strip_prefix('@')
        .unwrap_or(query.trim())
        .trim();
    if cleaned.is_empty() {
        return NicknameResolution::None;
    }
    let (raw_base, raw_suffix) = split_nickname_suffix(cleaned);
    let target_base = canonical_nickname(raw_base);
    let wanted_suffix = raw_suffix.strip_prefix('#').map(str::to_ascii_lowercase);

    let mut matched: Option<&str> = None;
    for peer in peers {
        let peer_base = canonical_nickname_base(&peer.nickname);
        if peer_base != target_base {
            continue;
        }
        if let Some(ref want) = wanted_suffix {
            let actual = identity_suffix_4(&peer.id, mode);
            if actual != *want {
                continue;
            }
        }
        if let Some(prev) = matched {
            if !prev.eq_ignore_ascii_case(&peer.id) {
                return NicknameResolution::Ambiguous;
            }
        } else {
            matched = Some(&peer.id);
        }
    }

    match matched {
        Some(id) => NicknameResolution::Unique(id.to_owned()),
        None => NicknameResolution::None,
    }
}

/// Parses a group member selector (`@alice`, `alice#a1b2`, `Ada Lovelace#deadbeef`).
///
/// Splits at the last `#` only when the trailing token is `4..=64` ASCII hex characters;
/// otherwise treats the entire string as the base nickname.
pub fn parse_member_selector(raw: &str) -> Option<MemberSelector> {
    let trimmed = raw.trim().strip_prefix('@').unwrap_or(raw.trim()).trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(hash_idx) = trimmed.rfind('#') {
        let base = trimmed[..hash_idx].trim();
        let suffix = trimmed[hash_idx + 1..].trim();
        if !base.is_empty()
            && (4..=64).contains(&suffix.len())
            && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(MemberSelector {
                base_name: base.to_owned(),
                hex_suffix: Some(suffix.to_ascii_lowercase()),
            });
        }
    }
    Some(MemberSelector {
        base_name: trimmed.to_owned(),
        hex_suffix: None,
    })
}

/// Resolves a [`MemberSelector`] against group `members` using NFC canonical nickname equality
/// and optional fingerprint hex suffix (`ends_with`). Returns `@{nickname}#{last8}` disambiguators
/// when ambiguous.
pub fn resolve_member_selector(
    raw_query: &str,
    members: &[MemberCandidate],
) -> MemberSelectionResult {
    let Some(selector) = parse_member_selector(raw_query) else {
        return MemberSelectionResult::None;
    };
    let target_base = canonical_nickname(&selector.base_name);

    let mut matches: Vec<&MemberCandidate> = members
        .iter()
        .filter(|m| {
            if canonical_nickname(&m.nickname) != target_base {
                return false;
            }
            match &selector.hex_suffix {
                Some(suffix) => m
                    .fingerprint_hex
                    .to_ascii_lowercase()
                    .ends_with(suffix.as_str()),
                None => true,
            }
        })
        .collect();

    // If splitting `#<4..=64 hex>` found no match, fall back to exact canonical match against the
    // full unsplit query so members whose nickname literally ends in `#<hex>` stay selectable.
    if matches.is_empty() && selector.hex_suffix.is_some() {
        let full_trimmed = raw_query
            .trim()
            .strip_prefix('@')
            .unwrap_or(raw_query.trim())
            .trim();
        let full_canonical = canonical_nickname(full_trimmed);
        matches = members
            .iter()
            .filter(|m| canonical_nickname(&m.nickname) == full_canonical)
            .collect();
    }

    match matches.as_slice() {
        [] => MemberSelectionResult::None,
        [only] => MemberSelectionResult::Unique(only.id.clone()),
        many => {
            let mut disambiguators: Vec<String> = many
                .iter()
                .map(|m| {
                    let fp = m.fingerprint_hex.to_ascii_lowercase();
                    let tail: String = fp
                        .chars()
                        .rev()
                        .take(8)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect();
                    format!("@{}#{tail}", m.nickname.trim())
                })
                .collect();
            bitchat_wire::compact_sort_unstable_by(&mut disambiguators, String::cmp);
            MemberSelectionResult::Ambiguous { disambiguators }
        }
    }
}

/// Resolves a geohash participant's 64-hex pubkey for `/block` or `/unblock` commands.
///
/// Accepts:
/// 1. Direct 64-hex pubkey match.
/// 2. Unique 4+ hex suffix match (when `query` is a pure hex string of len >= 4).
/// 3. Canonical nickname / `name#xxxx` resolution via [`NicknameSuffixMode::GeohashSuffix4`].
pub fn find_geohash_pubkey_for_block(
    query: &str,
    participants: &[NamedPeerEntry],
) -> NicknameResolution {
    let cleaned = query
        .trim()
        .strip_prefix('@')
        .unwrap_or(query.trim())
        .trim();
    if cleaned.is_empty() {
        return NicknameResolution::None;
    }

    // 1. Exact 64-hex pubkey match.
    if cleaned.len() == 64 && cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Some(found) = participants
            .iter()
            .find(|p| p.id.eq_ignore_ascii_case(cleaned))
        {
            return NicknameResolution::Unique(found.id.to_ascii_lowercase());
        }
    }

    // 2. Check both nickname resolution and short hex suffix resolution; if they uniquely resolve
    //    to *different* peers (e.g. nickname "abcd" vs another peer's pubkey ending in "abcd"),
    //    fail closed as Ambiguous rather than blocking the wrong peer.
    let by_name =
        resolve_peer_id_for_nickname(cleaned, participants, NicknameSuffixMode::GeohashSuffix4);
    let by_short = find_pubkey_by_short_id(cleaned, participants);
    match (by_name, by_short) {
        (NicknameResolution::Ambiguous, _) | (_, NicknameResolution::Ambiguous) => {
            NicknameResolution::Ambiguous
        }
        (NicknameResolution::Unique(a), NicknameResolution::Unique(b)) => {
            if a.eq_ignore_ascii_case(&b) {
                NicknameResolution::Unique(a)
            } else {
                NicknameResolution::Ambiguous
            }
        }
        (NicknameResolution::Unique(a), NicknameResolution::None) => NicknameResolution::Unique(a),
        (NicknameResolution::None, NicknameResolution::Unique(b)) => NicknameResolution::Unique(b),
        (NicknameResolution::None, NicknameResolution::None) => NicknameResolution::None,
    }
}

/// Resolves a short hex pubkey suffix (4..=64 hex chars, optional leading `#`) against `participants`.
pub fn find_pubkey_by_short_id(
    short_id: &str,
    participants: &[NamedPeerEntry],
) -> NicknameResolution {
    let cleaned = short_id
        .trim()
        .strip_prefix('#')
        .unwrap_or(short_id.trim())
        .to_ascii_lowercase();
    if cleaned.len() < 4 || cleaned.len() > 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return NicknameResolution::None;
    }
    let mut matched: Option<String> = None;
    for p in participants {
        let lower_id = p.id.to_ascii_lowercase();
        if lower_id.ends_with(&cleaned) || lower_id.starts_with(&cleaned) {
            if let Some(ref prev) = matched {
                if *prev != lower_id {
                    return NicknameResolution::Ambiguous;
                }
            } else {
                matched = Some(lower_id);
            }
        }
    }
    match matched {
        Some(id) => NicknameResolution::Unique(id),
        None => NicknameResolution::None,
    }
}

/// Truncates `name` to at most `max_bytes` UTF-8 bytes without splitting any extended Unicode
/// grapheme cluster (preserving emoji ZWJ sequences and combining marks).
pub fn truncate_nickname_utf8_bytes(name: &str, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name.to_owned();
    }
    let mut out = String::with_capacity(max_bytes);
    for grapheme in name.graphemes(true) {
        if out.len() + grapheme.len() > max_bytes {
            break;
        }
        out.push_str(grapheme);
    }
    out
}

/// Truncates `name` to at most `max_units` UTF-16 code units without splitting any extended
/// Unicode grapheme cluster (matches Android `String.length` / iOS `NSString.length` caps).
pub fn truncate_nickname_utf16_units(name: &str, max_units: usize) -> String {
    let mut used = 0usize;
    let mut out = String::new();
    for grapheme in name.graphemes(true) {
        let units: usize = grapheme.chars().map(char::len_utf16).sum();
        if used + units > max_units {
            break;
        }
        used += units;
        out.push_str(grapheme);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_peer_nickname_rejects_invisible_and_preserves_zwj_inside_visible() {
        assert_eq!(clean_peer_nickname(None), None);
        assert_eq!(clean_peer_nickname(Some("   \t\n  ")), None);
        // Zero-width / BiDi format-only names are invisible.
        assert_eq!(clean_peer_nickname(Some("\u{200B}\u{200D}\u{202E}")), None);
        assert_eq!(clean_peer_nickname(Some("\u{00A0}\u{3000}")), None);
        assert_eq!(clean_peer_nickname(Some("\u{0007}\u{001B}")), None);
        // Visible name containing ZWJ emoji stays intact.
        assert_eq!(
            clean_peer_nickname(Some("  👩‍💻 alice  ")),
            Some("👩‍💻 alice".to_owned())
        );
        assert_eq!(
            peer_nickname_or_anonymous(Some("\u{200B}"), "deadbeef12345678"),
            "anondead"
        );
    }

    #[test]
    fn double_nfc_canonicalization_and_impersonation_proof_disambiguation() {
        // NFD "Cafe\u{0301}" vs NFC "Café" collide canonically.
        let nfd = "Cafe\u{0301}";
        let nfc = "CAFÉ";
        assert_eq!(canonical_nickname(nfd), canonical_nickname(nfc));

        // Self-claimed "#1234" is stripped before duplicate detection and display disambiguation.
        let names = vec!["alice#9999".to_owned(), "Alice".to_owned()];
        let dups = duplicate_base_names(&names);
        assert!(dups.contains("alice"));
        assert_eq!(
            disambiguated_display_name(
                "abcd000011112222",
                "alice#9999",
                &dups,
                NicknameSuffixMode::MeshPrefix4
            ),
            "alice#abcd"
        );

        let peers = vec![
            NamedPeerEntry {
                id: "1111000000000000".into(),
                nickname: "alice#2222".into(), // malicious self-claimed suffix!
            },
            NamedPeerEntry {
                id: "2222000000000000".into(),
                nickname: "Alice".into(),
            },
        ];
        // Unqualified "alice" is ambiguous.
        assert_eq!(
            resolve_peer_id_for_nickname("@alice", &peers, NicknameSuffixMode::MeshPrefix4),
            NicknameResolution::Ambiguous
        );
        // "@alice#2222" MUST resolve to peer 2222..., NOT peer 1111... who claimed "#2222"!
        assert_eq!(
            resolve_peer_id_for_nickname("@alice#2222", &peers, NicknameSuffixMode::MeshPrefix4),
            NicknameResolution::Unique("2222000000000000".into())
        );
    }

    #[test]
    fn member_selector_and_grapheme_safe_truncation() {
        let members = vec![
            MemberCandidate {
                id: "m1".into(),
                nickname: "Ada".into(),
                fingerprint_hex: "000000000000000000000000000000000000000000000000000000001111aaaa"
                    .into(),
            },
            MemberCandidate {
                id: "m2".into(),
                nickname: "ada".into(),
                fingerprint_hex: "000000000000000000000000000000000000000000000000000000002222bbbb"
                    .into(),
            },
        ];
        assert_eq!(
            resolve_member_selector("@ada", &members),
            MemberSelectionResult::Ambiguous {
                disambiguators: vec!["@Ada#1111aaaa".into(), "@ada#2222bbbb".into()]
            }
        );
        assert_eq!(
            resolve_member_selector("@ada#2222bbbb", &members),
            MemberSelectionResult::Unique("m2".into())
        );

        // Family emoji ZWJ cluster is 25 UTF-8 bytes / 11 UTF-16 code units; never split mid-cluster.
        let family = "👨‍👩‍👧‍👦";
        let s = format!("ab{family}");
        assert_eq!(truncate_nickname_utf8_bytes(&s, 10), "ab");
        assert_eq!(truncate_nickname_utf16_units(&s, 5), "ab");
        assert_eq!(truncate_nickname_utf16_units(&s, 13), s);
    }
}
