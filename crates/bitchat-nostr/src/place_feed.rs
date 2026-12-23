//! Pure deterministic Place Feed / Location Notes domain helpers:
//! nickname sanitization, NIP-40 expiry calculation, engagement scoring, and
//! deterministic sorting/filtering/search matching iOS & Android `PlaceFeedOrganizer`.

use std::collections::HashSet;

pub const PLACE_FEED_MAX_CONTENT_CHARS: usize = 16_000;
pub const PLACE_FEED_MAX_COMPOSER_BYTES: usize = 512;
pub const PLACE_FEED_MAX_NICKNAME_UTF8_BYTES: usize = 32;
/// Minimum NIP-13 PoW bits to earn verified-PoW status & engagement bonus (matches iOS & Android).
pub const PLACE_FEED_VERIFIED_POW_THRESHOLD_BITS: u32 = 8;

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

    fn mk_post(id: &str, created: i64, urgent: bool, pow: u32, replies: u32, reacts: u32) -> PlaceFeedPostSummary {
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
        assert_eq!(sanitize_place_feed_nickname("  alice\n\t "), Some("alice".into()));
        assert_eq!(sanitize_place_feed_nickname("\r\n\u{0007}"), None);
        // 10 4-byte emoji = 40 bytes -> truncated to 8 emoji = 32 bytes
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
            mk_post("reacted", 200, false, 0, 0, 2), // 4 pts
            mk_post("discussed", 100, false, 12, 1, 0), // 3 + 2 = 5 pts
        ];
        assert_eq!(
            organize_place_feed_posts(&top_posts, PlaceFeedSort::Top, PlaceFeedFilter::All, "", &[]),
            vec!["discussed", "reacted", "quiet"]
        );
    }
}
