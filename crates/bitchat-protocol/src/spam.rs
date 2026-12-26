//! Cross-platform Sans-I/O anti-spam engine (rate limiting + repetition detection).
//!
//! Unifies the Android (`com.bitchat.android.spam`) and iOS (`Services/Spam`) filters:
//! - Timestamp-ordered multi-bucket [`TokenBucketSchedule`] (messages, characters, links)
//!   that handles out-of-order relay backfill and mesh gossip sync without penalizing
//!   bursts of historical messages.
//! - Zero-dependency linear-time [`count_links`] matching the exact chat linkifier contract.
//! - Unicode NFKD + GeneralCategory normalization ([`normalize_text`]) that defeats
//!   invisible-character, combining-accent, math-alphanumeric, fullwidth, and whitespace disguises.
//! - Autocorrelation ([`self_similarity`], [`self_similarity_reaches`]) for single-message
//!   repeated characters/phrases.
//! - Multi-peak cross-correlation ([`align_texts`], [`cross_similarity`]) accelerated by
//!   sorted trigram overlap and exact diagonal upper bounds ([`alignment_upper_bound`]) for
//!   both per-sender and cross-user Sybil spam detection.

use std::collections::{HashMap, VecDeque};

use bitchat_wire::parse_reaction;
use icu_normalizer::DecomposingNormalizer;
use icu_properties::props::GeneralCategory;
use icu_properties::CodePointMapData;

const BUCKET_EPSILON: f64 = 1e-9;
const MAX_REACTION_CONTROL_SCALARS: usize = 80;

/// Verdict produced by [`SpamFilter::check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpamVerdict {
    Allowed,
    MessageRate,
    CharacterRate,
    LinkRate,
    RepeatedMessage,
    RepeatedAcrossUsers,
    RepeatedCharacters,
}

impl SpamVerdict {
    #[inline]
    pub const fn is_spam(self) -> bool {
        !matches!(self, Self::Allowed)
    }
}

/// Configuration for a single continuously refilling token bucket.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TokenBucketConfig {
    pub capacity: f64,
    pub refill_per_second: f64,
}

/// Repetition-detection tunables matching iOS & Android defaults.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RepetitionConfig {
    /// Messages shorter than this (normalized scalars) skip self-repetition checks.
    pub min_repeated_characters_length: usize,
    /// Hide when some shift matches itself at this fraction of overlapping positions.
    pub repeated_characters_threshold: f64,
    /// Messages shorter than this skip per-sender history comparison.
    pub min_repeated_message_length: usize,
    /// Two messages count as near-copies when their best alignment meets this score.
    pub repeated_message_similarity: f64,
    /// How many near-copies of one text a sender may post within `history_window_ms`.
    pub allowed_repeats: usize,
    /// How many near-copies other senders may have posted within `history_window_ms`.
    pub cross_user_allowed_repeats: usize,
    /// Messages shorter than this skip cross-user comparison.
    pub cross_user_min_length: usize,
    /// Recent messages from all senders kept for cross-user comparison.
    pub cross_user_history_size: usize,
    /// Max cross-user candidates passing trigram check to evaluate with diagonal bound per message.
    pub cross_user_max_comparisons: usize,
    /// Max cross-user full alignments per message.
    pub cross_user_max_alignments: usize,
    /// Recent messages per sender kept for comparison.
    pub history_size: usize,
    /// Time window (ms) within which two messages can be considered repeats.
    pub history_window_ms: i64,
    /// Maximum normalized code points analyzed for self-similarity.
    pub max_analyzed_length: usize,
    /// Maximum normalized code points compared across messages.
    pub max_compared_length: usize,
    /// Maximum correlation peaks combined during cross-alignment.
    pub max_alignment_peaks: usize,
    /// Minimum consecutive run length for secondary peaks.
    pub min_peak_run: usize,
    /// Minimum shared trigram ratio required before running alignment.
    pub min_shared_trigrams: f64,
}

impl Default for RepetitionConfig {
    fn default() -> Self {
        Self {
            min_repeated_characters_length: 32,
            repeated_characters_threshold: 0.85,
            min_repeated_message_length: 10,
            repeated_message_similarity: 0.8,
            allowed_repeats: 1,
            cross_user_allowed_repeats: 2,
            cross_user_min_length: 16,
            cross_user_history_size: 200,
            cross_user_max_comparisons: 64,
            cross_user_max_alignments: 8,
            history_size: 10,
            history_window_ms: 10 * 60 * 1_000,
            max_analyzed_length: 1_000,
            max_compared_length: 280,
            max_alignment_peaks: 3,
            min_peak_run: 3,
            min_shared_trigrams: 0.25,
        }
    }
}

/// Complete configuration for [`SpamFilter`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SpamFilterConfig {
    /// Messages per sender: burst of 6, then +1 every 10 seconds.
    pub message_bucket: TokenBucketConfig,
    /// Characters per sender: 1200/min, continuous refill (20/sec).
    pub character_bucket: TokenBucketConfig,
    /// Links per sender: 2/min, continuous refill (1 per 30 sec).
    pub link_bucket: TokenBucketConfig,
    pub repetition: RepetitionConfig,
    /// How far in the past a message timestamp is trusted (`[now - max_backdate_ms, now]`).
    pub max_backdate_ms: i64,
    /// Maximum number of least-recently-active senders retained.
    pub max_tracked_senders: usize,
    /// Maximum number of verdicts remembered by message ID (FIFO).
    pub max_remembered_verdicts: usize,
}

impl Default for SpamFilterConfig {
    fn default() -> Self {
        Self {
            message_bucket: TokenBucketConfig {
                capacity: 6.0,
                refill_per_second: 1.0 / 10.0,
            },
            character_bucket: TokenBucketConfig {
                capacity: 1200.0,
                refill_per_second: 1200.0 / 60.0,
            },
            link_bucket: TokenBucketConfig {
                capacity: 2.0,
                refill_per_second: 2.0 / 60.0,
            },
            repetition: RepetitionConfig::default(),
            max_backdate_ms: 60 * 60 * 1_000,
            max_tracked_senders: 1_000,
            max_remembered_verdicts: 4_000,
        }
    }
}

// ---------------------------------------------------------------------------
// Link Counter (zero-allocation linear scanner)
// ---------------------------------------------------------------------------

#[inline]
fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

#[inline]
fn is_link_whitespace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\u{000B}'
            | '\u{000C}'
            | '\r'
            | ' '
            | '\u{0085}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'
            ..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

#[inline]
fn is_domain_label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

#[inline]
fn match_http_scheme(bytes: &[u8]) -> Option<usize> {
    if bytes.len() >= 8
        && bytes[0].eq_ignore_ascii_case(&b'h')
        && bytes[1].eq_ignore_ascii_case(&b't')
        && bytes[2].eq_ignore_ascii_case(&b't')
        && bytes[3].eq_ignore_ascii_case(&b'p')
        && bytes[4].eq_ignore_ascii_case(&b's')
        && bytes[5] == b':'
        && bytes[6] == b'/'
        && bytes[7] == b'/'
    {
        return Some(8);
    }
    if bytes.len() >= 7
        && bytes[0].eq_ignore_ascii_case(&b'h')
        && bytes[1].eq_ignore_ascii_case(&b't')
        && bytes[2].eq_ignore_ascii_case(&b't')
        && bytes[3].eq_ignore_ascii_case(&b'p')
        && bytes[4] == b':'
        && bytes[5] == b'/'
        && bytes[6] == b'/'
    {
        return Some(7);
    }
    None
}

#[inline]
fn match_www_dot(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && bytes[0].eq_ignore_ascii_case(&b'w')
        && bytes[1].eq_ignore_ascii_case(&b'w')
        && bytes[2].eq_ignore_ascii_case(&b'w')
        && bytes[3] == b'.'
}

fn consume_url_body(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 128 {
            if is_link_whitespace(b as char) || b == b'<' || b == b'>' {
                return i;
            }
            i += 1;
        } else {
            let Some(ch) = text[i..].chars().next() else {
                return i;
            };
            if is_link_whitespace(ch) {
                return i;
            }
            i += ch.len_utf8();
        }
    }
    i
}

#[inline]
fn next_char_at(text: &str, idx: usize) -> Option<(char, usize)> {
    let bytes = text.as_bytes();
    if idx >= bytes.len() {
        return None;
    }
    let b = bytes[idx];
    if b < 128 {
        Some((b as char, 1))
    } else {
        text[idx..].chars().next().map(|c| (c, c.len_utf8()))
    }
}

#[inline]
fn last_char_in(text: &str, start: usize, end: usize) -> Option<char> {
    if start >= end {
        return None;
    }
    let b = text.as_bytes()[end - 1];
    if b < 128 {
        Some(b as char)
    } else {
        text[start..end].chars().next_back()
    }
}

/// Counts links matching the exact iOS & Android chat linkifier regex:
/// `(?i)(?<![\w@.\-])(?:https?://[^\s<>]+|www\.[^\s<>]+|[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.[a-z]{2,}(?:/[^\s<>]*)?)(?![\w@])`
///
/// Linear-time with zero heap allocations and zero backtracking risk.
pub fn count_links(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    let mut prev_char: Option<char> = None;

    while let Some((ch, ch_len)) = next_char_at(text, i) {
        let lookbehind_blocked =
            prev_char.is_some_and(|p| is_word_char(p) || matches!(p, '@' | '.' | '-'));

        if !lookbehind_blocked {
            // Branch 1: https?://[^\s<>]+
            if let Some(prefix_len) = match_http_scheme(&bytes[i..]) {
                let end = consume_url_body(text, i + prefix_len);
                if end > i + prefix_len {
                    count += 1;
                    prev_char = last_char_in(text, i, end);
                    i = end;
                    continue;
                }
            }

            // Branch 2: www\.[^\s<>]+
            if match_www_dot(&bytes[i..]) {
                let end = consume_url_body(text, i + 4);
                if end > i + 4 {
                    count += 1;
                    prev_char = last_char_in(text, i, end);
                    i = end;
                    continue;
                }
            }

            // Branch 3: [a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.[a-z]{2,}(?:/[^\s<>]*)?(?![\w@])
            if is_domain_label_byte(bytes[i]) {
                if let Some(end) = match_bare_domain(text, i) {
                    count += 1;
                    prev_char = last_char_in(text, i, end);
                    i = end;
                    continue;
                }
            }
        }

        prev_char = Some(ch);
        i += ch_len;
    }

    count
}

fn match_bare_domain(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    // Scan maximal chain of `label ('.' label)*` where each label is `[a-zA-Z0-9-]+`.
    let mut pos = start;
    while pos < bytes.len() && is_domain_label_byte(bytes[pos]) {
        pos += 1;
    }
    let first_label_end = pos;
    let mut label_count = 1usize;
    while pos + 1 < bytes.len() && bytes[pos] == b'.' && is_domain_label_byte(bytes[pos + 1]) {
        pos += 1; // skip '.'
        while pos < bytes.len() && is_domain_label_byte(bytes[pos]) {
            pos += 1;
        }
        label_count += 1;
    }
    if label_count < 2 {
        return None;
    }

    // Walk candidate final labels right-to-left (greedy longest match first) with zero allocations.
    let mut label_end = pos;
    while label_end > first_label_end {
        let mut label_start = label_end;
        while label_start > start && bytes[label_start - 1] != b'.' {
            label_start -= 1;
        }
        // Count leading ASCII letters in this candidate TLD label.
        let mut alpha_len = 0usize;
        while label_start + alpha_len < label_end
            && bytes[label_start + alpha_len].is_ascii_alphabetic()
        {
            alpha_len += 1;
        }
        if alpha_len >= 2 {
            if label_start + alpha_len == label_end {
                // Entire label is ASCII letters; optional `/[^\s<>]*` path may follow.
                let cand_end = if label_end < bytes.len() && bytes[label_end] == b'/' {
                    consume_url_body(text, label_end + 1)
                } else {
                    label_end
                };
                let next_char = next_char_at(text, cand_end).map(|(c, _)| c);
                if !next_char.is_some_and(|c| is_word_char(c) || c == '@') {
                    return Some(cand_end);
                }
            } else if bytes[label_start + alpha_len] == b'-' {
                // `'-'` is not in `[\w@]`, so regex matches up to before `'-'`.
                return Some(label_start + alpha_len);
            }
        }
        if label_start <= start + 1 {
            break;
        }
        label_end = label_start - 1; // step back over '.' to previous label's end
    }

    None
}

// ---------------------------------------------------------------------------
// Repetition Detector (NFKD normalization, autocorrelation, multi-peak align)
// ---------------------------------------------------------------------------

/// Normalizes `text` to Unicode code points for repetition comparison only (never for display):
/// - Bounds input to `max_length * 4` scalars up front.
/// - Applies NFKD compatibility decomposition (folding fullwidth & math-styled letters and
///   splitting combining accents).
/// - Drops combining marks (`Mn`, `Mc`, `Me`) and invisible/non-whitespace controls (`Cf`, `Cc`).
/// - Collapses whitespace runs to a single ASCII space (dropping leading/trailing whitespace).
/// - Applies single-scalar lowercase folding and caps output to `max_length` code points.
pub fn normalize_text(text: &str, max_length: usize) -> Vec<u32> {
    if max_length == 0 || text.is_empty() {
        return Vec::new();
    }
    let normalizer = DecomposingNormalizer::new_nfkd();
    let gc_map = CodePointMapData::<GeneralCategory>::new();

    let scalar_budget = max_length.saturating_mul(4);
    let mut out = Vec::with_capacity(max_length.min(text.len()));
    let mut pending_space = false;

    for ch in normalizer.normalize_iter(text.chars().take(scalar_budget)) {
        if out.len() >= max_length {
            break;
        }
        let gc = gc_map.get(ch);
        let is_mark = matches!(
            gc,
            GeneralCategory::NonspacingMark
                | GeneralCategory::SpacingMark
                | GeneralCategory::EnclosingMark
        );
        if is_mark {
            continue;
        }
        let is_ws = ch.is_whitespace()
            || matches!(
                gc,
                GeneralCategory::SpaceSeparator
                    | GeneralCategory::LineSeparator
                    | GeneralCategory::ParagraphSeparator
            );
        let is_invisible = matches!(gc, GeneralCategory::Format)
            || (matches!(gc, GeneralCategory::Control) && !is_ws);
        if is_invisible {
            continue;
        }
        if is_ws {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space && out.len() + 1 < max_length {
            out.push(' ' as u32);
        }
        pending_space = false;
        let mut lower_iter = ch.to_lowercase();
        let lowered = match (lower_iter.next(), lower_iter.next()) {
            (Some(single), None) => single as u32,
            _ => ch as u32,
        };
        out.push(lowered);
    }

    out
}

/// Highest autocorrelation of `text` over shifts `1..=n/2`: fraction of overlapping positions
/// where `text[i] == text[i + lag]`.
pub fn self_similarity(text: &[u32]) -> f64 {
    let n = text.len();
    if n < 2 {
        return 0.0;
    }
    let mut best = 0.0_f64;
    for lag in 1..=(n / 2) {
        let overlap = n - lag;
        let mut matches = 0usize;
        for i in 0..overlap {
            if text[i] == text[i + lag] {
                matches += 1;
            }
        }
        let score = matches as f64 / overlap as f64;
        if score > best {
            best = score;
        }
    }
    best
}

/// Fast early-exit check mathematically equivalent to `self_similarity(text) >= threshold`.
pub fn self_similarity_reaches(text: &[u32], threshold: f64) -> bool {
    let n = text.len();
    if n < 2 {
        return threshold <= 0.0;
    }
    for lag in 1..=(n / 2) {
        let overlap = n - lag;
        let mut mismatches = 0usize;
        let mut possible = true;
        for i in 0..overlap {
            if text[i] != text[i + lag] {
                mismatches += 1;
                if ((overlap - mismatches) as f64 / overlap as f64) < threshold {
                    possible = false;
                    break;
                }
            }
        }
        if possible {
            return true;
        }
    }
    false
}

/// One diagonal peak in cross-correlation: `b[j]` aligned under `a[j + shift]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlignmentPeak {
    pub shift: i32,
    pub matches: u32,
}

/// Result of multi-peak cross-alignment between two normalized code-point sequences.
#[derive(Debug, Clone, PartialEq)]
pub struct TextAlignment {
    pub peaks: Vec<AlignmentPeak>,
    pub matches: u32,
    pub score: f64,
}

/// Cross-correlation similarity score (`align_texts(a, b, max_peaks, min_run).score`).
pub fn cross_similarity(a: &[u32], b: &[u32], max_peaks: usize, min_run: usize) -> f64 {
    align_texts(a, b, max_peaks, min_run).score
}

/// Multi-peak greedy cross-correlation tolerating insertions, deletions, and substitutions.
///
/// Matches iOS & Android `RepetitionDetector.align` exactly (first peak `min_run = 1`,
/// subsequent peaks `min_run`, non-overlapping claimed positions, strictly `gain > best_gain`
/// tie-breaking over `shift in -(b.len() - 1) .. a.len()`).
pub fn align_texts(a: &[u32], b: &[u32], max_peaks: usize, min_run: usize) -> TextAlignment {
    if a.is_empty() || b.is_empty() || max_peaks == 0 {
        return TextAlignment {
            peaks: Vec::new(),
            matches: 0,
            score: 0.0,
        };
    }
    let mut used_a = vec![false; a.len()];
    let mut used_b = vec![false; b.len()];
    let mut peaks = Vec::with_capacity(max_peaks);
    let mut total = 0usize;

    let min_shift = -((b.len() - 1) as isize);
    let max_shift_excl = a.len() as isize;

    while peaks.len() < max_peaks {
        let run = if peaks.is_empty() { 1 } else { min_run.max(1) };
        let mut best_gain = 0usize;
        let mut best_shift = 0isize;

        for shift in min_shift..max_shift_excl {
            let from = (-shift).max(0) as usize;
            let to = b.len().min((a.len() as isize - shift) as usize);
            if to.saturating_sub(from) <= best_gain {
                continue;
            }
            let gain = run_matches(a, b, shift, from, to, &mut used_a, &mut used_b, run, false);
            if gain > best_gain {
                best_gain = gain;
                best_shift = shift;
            }
        }

        if best_gain < run {
            break;
        }
        let from = (-best_shift).max(0) as usize;
        let to = b.len().min((a.len() as isize - best_shift) as usize);
        let _ = run_matches(
            a,
            b,
            best_shift,
            from,
            to,
            &mut used_a,
            &mut used_b,
            run,
            true,
        );
        peaks.push(AlignmentPeak {
            shift: best_shift as i32,
            matches: best_gain as u32,
        });
        total += best_gain;
    }

    let longer = a.len().max(b.len()) as f64;
    TextAlignment {
        peaks,
        matches: total as u32,
        score: total as f64 / longer,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_matches(
    a: &[u32],
    b: &[u32],
    shift: isize,
    from: usize,
    to: usize,
    used_a: &mut [bool],
    used_b: &mut [bool],
    min_run: usize,
    mark: bool,
) -> usize {
    let mut gain = 0usize;
    let mut run_start: Option<usize> = None;
    for j in from..=to {
        let hit = if j < to {
            let a_idx = (j as isize + shift) as usize;
            !used_b[j] && !used_a[a_idx] && a[a_idx] == b[j]
        } else {
            false
        };
        if hit {
            if run_start.is_none() {
                run_start = Some(j);
            }
        } else if let Some(start) = run_start {
            let len = j - start;
            if len >= min_run {
                gain += len;
                if mark {
                    for k in start..j {
                        used_b[k] = true;
                        used_a[(k as isize + shift) as usize] = true;
                    }
                }
            }
            run_start = None;
        }
    }
    gain
}

/// Builds a map from code point to sorted indices in `text`, used by [`alignment_upper_bound`].
pub fn char_positions(text: &[u32]) -> HashMap<u32, Vec<usize>> {
    let mut positions: HashMap<u32, Vec<usize>> = HashMap::new();
    for (idx, &cp) in text.iter().enumerate() {
        positions.entry(cp).or_default().push(idx);
    }
    positions
}

/// Exact mathematical upper bound on `align_texts(a, b, max_peaks, min_run).matches`.
///
/// Sums the `max_peaks` fullest diagonal match counts (capped by `min(a.len(), b.len())`).
/// Any pair whose upper bound fails the similarity threshold is guaranteed to fail `align_texts`.
pub fn alignment_upper_bound(
    a: &[u32],
    b: &[u32],
    positions_in_b: &HashMap<u32, Vec<usize>>,
    max_peaks: usize,
) -> usize {
    if a.is_empty() || b.is_empty() || max_peaks == 0 {
        return 0;
    }
    let mut diagonals = vec![0usize; a.len() + b.len() - 1];
    let offset = b.len() - 1;
    for (i, cp) in a.iter().enumerate() {
        if let Some(indices) = positions_in_b.get(cp) {
            for &j in indices {
                diagonals[i + offset - j] += 1;
            }
        }
    }
    let mut top = vec![0usize; max_peaks];
    for count in diagonals {
        let last = top.len() - 1;
        if count > top[last] {
            let mut k = last;
            while k > 0 && top[k - 1] < count {
                top[k] = top[k - 1];
                k -= 1;
            }
            top[k] = count;
        }
    }
    top.into_iter().sum::<usize>().min(a.len().min(b.len()))
}

/// Distinct character trigrams as sorted 32-bit hashes (matching Android & iOS).
pub fn trigrams(text: &[u32]) -> Vec<i32> {
    if text.len() < 3 {
        return Vec::new();
    }
    let mut hashes: Vec<i32> = text
        .windows(3)
        .map(|w| {
            (w[0] as i32)
                .wrapping_mul(31)
                .wrapping_add(w[1] as i32)
                .wrapping_mul(31)
                .wrapping_add(w[2] as i32)
        })
        .collect();
    bitchat_wire::compact_sort_unstable_by(&mut hashes, i32::cmp);
    hashes.dedup();
    hashes
}

/// Shared trigrams divided by the larger trigram set size (`1.0` when either slice is empty).
pub fn trigram_overlap(a: &[i32], b: &[i32]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 1.0;
    }
    let (mut i, mut j, mut shared) = (0usize, 0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                shared += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    shared as f64 / a.len().max(b.len()) as f64
}

/// Whether `content` is a standalone `[react:<id>:<emoji>]` control payload eligible for
/// text/repetition exemption (matching iOS `SpamFilter.isReactionControl`).
pub fn is_reaction_control(content: &str) -> bool {
    if content.len() > MAX_REACTION_CONTROL_SCALARS * 4 || !content.as_bytes().contains(&b'[') {
        return false;
    }
    if content.chars().count() > MAX_REACTION_CONTROL_SCALARS {
        return false;
    }
    let Some(parsed) = parse_reaction(content) else {
        return false;
    };
    !has_disallowed_reaction_scalar(&parsed.target_short_id)
        && !has_disallowed_reaction_scalar(&parsed.emoji)
}

fn has_disallowed_reaction_scalar(s: &str) -> bool {
    s.chars()
        .any(|c| c == '@' || c.is_whitespace() || c.is_control())
}

// ---------------------------------------------------------------------------
// Timestamp-Ordered Token Bucket Schedule
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ScheduleEntry {
    time_ms: i64,
    costs: [f64; 3],
}

/// Multi-bucket token schedule evaluated on message timestamps rather than arrival order.
///
/// Admits live in-order traffic in O(1) via a cached tail state and replays from the
/// checkpoint for out-of-order backfill/gossip messages.
#[derive(Debug, Clone)]
pub struct TokenBucketSchedule {
    buckets: [TokenBucketConfig; 3],
    entries: Vec<ScheduleEntry>,
    checkpoint_ms: Option<i64>,
    checkpoint_tokens: [f64; 3],
    tail_time_ms: Option<i64>,
    tail_tokens: [f64; 3],
}

impl TokenBucketSchedule {
    pub fn new(buckets: [TokenBucketConfig; 3]) -> Self {
        let initial = [
            buckets[0].capacity,
            buckets[1].capacity,
            buckets[2].capacity,
        ];
        Self {
            buckets,
            entries: Vec::new(),
            checkpoint_ms: None,
            checkpoint_tokens: initial,
            tail_time_ms: None,
            tail_tokens: initial,
        }
    }

    /// Admits and records the event if all 3 buckets can cover `costs` at `time_ms`.
    /// Returns `None` on success, or `Some(bucket_index)` for the first bucket that ran dry.
    pub fn try_admit(&mut self, time_ms: i64, costs: [f64; 3]) -> Option<usize> {
        let time = match self.checkpoint_ms {
            Some(cp) => cp.max(time_ms),
            None => time_ms,
        };
        let mut insert_at = self.entries.len();
        while insert_at > 0 && self.entries[insert_at - 1].time_ms > time {
            insert_at -= 1;
        }

        // O(1) fast path for live in-order arrivals.
        if insert_at == self.entries.len() {
            let mut tokens = self.tail_tokens;
            self.refill(&mut tokens, self.tail_time_ms, time);
            for (b, cost) in costs.iter().enumerate() {
                tokens[b] -= *cost;
                if tokens[b] < -BUCKET_EPSILON {
                    return Some(b);
                }
            }
            self.entries.push(ScheduleEntry {
                time_ms: time,
                costs,
            });
            self.tail_tokens = tokens;
            self.tail_time_ms = Some(time);
            return None;
        }

        // Out-of-order insertion: replay from checkpoint through newest entry.
        let candidate = ScheduleEntry {
            time_ms: time,
            costs,
        };
        let mut tokens = self.checkpoint_tokens;
        let mut last_ms = self.checkpoint_ms;
        for i in 0..=self.entries.len() {
            let entry = if i < insert_at {
                &self.entries[i]
            } else if i == insert_at {
                &candidate
            } else {
                &self.entries[i - 1]
            };
            self.refill(&mut tokens, last_ms, entry.time_ms);
            last_ms = Some(entry.time_ms);
            for (b, cost) in entry.costs.iter().enumerate() {
                tokens[b] -= *cost;
                if tokens[b] < -BUCKET_EPSILON {
                    return Some(b);
                }
            }
        }
        self.entries.insert(insert_at, candidate);
        self.tail_tokens = tokens;
        self.tail_time_ms = last_ms;
        None
    }

    /// Pulls timestamps ahead of `now_ms` back to `now_ms` so a backward wall-clock jump
    /// does not freeze token refills for the entire rollback duration.
    pub fn pull_back_future(&mut self, now_ms: i64) {
        if let Some(cp) = self.checkpoint_ms {
            if cp > now_ms {
                self.checkpoint_ms = Some(now_ms);
            }
        }
        for entry in &mut self.entries {
            if entry.time_ms > now_ms {
                entry.time_ms = now_ms;
            }
        }
        if let Some(tail) = self.tail_time_ms {
            if tail > now_ms {
                self.tail_time_ms = Some(now_ms);
            }
        }
    }

    /// Folds entries strictly older than `cutoff_ms` into the checkpoint.
    pub fn prune(&mut self, cutoff_ms: i64) {
        let mut folded = 0usize;
        while folded < self.entries.len() && self.entries[folded].time_ms < cutoff_ms {
            let entry_time = self.entries[folded].time_ms;
            let entry_costs = self.entries[folded].costs;
            let mut cp_tokens = self.checkpoint_tokens;
            self.refill(&mut cp_tokens, self.checkpoint_ms, entry_time);
            for (b, cost) in entry_costs.iter().enumerate() {
                cp_tokens[b] -= *cost;
            }
            self.checkpoint_tokens = cp_tokens;
            self.checkpoint_ms = Some(entry_time);
            folded += 1;
        }
        if folded > 0 {
            self.entries.drain(0..folded);
            if self.entries.is_empty() {
                self.tail_tokens = self.checkpoint_tokens;
                self.tail_time_ms = self.checkpoint_ms;
            }
        }
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn tail_tokens(&self) -> [f64; 3] {
        self.tail_tokens
    }

    fn refill(&self, tokens: &mut [f64; 3], from_ms: Option<i64>, to_ms: i64) {
        let Some(from) = from_ms else {
            return;
        };
        if to_ms <= from {
            return;
        }
        let seconds = (to_ms.saturating_sub(from)) as f64 / 1000.0;
        for (b, bucket) in self.buckets.iter().enumerate() {
            tokens[b] = (tokens[b] + seconds * bucket.refill_per_second).min(bucket.capacity);
        }
    }
}

// ---------------------------------------------------------------------------
// Stateful Sans-I/O SpamFilter
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Fingerprint {
    time_ms: i64,
    text: Vec<u32>,
    trigrams: Vec<i32>,
}

#[derive(Debug, Clone)]
struct SharedEntry {
    sender_key: String,
    fingerprint: Fingerprint,
}

#[derive(Debug, Clone)]
struct SenderState {
    rate: TokenBucketSchedule,
    history: VecDeque<Fingerprint>,
    last_active: u64,
}

struct ComparisonBudget {
    comparisons: usize,
    alignments: usize,
    positions: Option<HashMap<u32, Vec<usize>>>,
}

impl ComparisonBudget {
    fn is_spent(&self) -> bool {
        self.comparisons == 0 || self.alignments == 0
    }
}

/// Pure Sans-I/O anti-spam engine (pass `now_ms` explicitly for deterministic testing).
pub struct SpamFilter {
    enabled: bool,
    config: SpamFilterConfig,
    activity: u64,
    senders: HashMap<String, SenderState>,
    recent_texts: VecDeque<SharedEntry>,
    recent_texts_start: usize,
    recent_trigrams: HashMap<i32, VecDeque<usize>>,
    verdicts: HashMap<String, SpamVerdict>,
    verdict_order: VecDeque<String>,
}

impl Default for SpamFilter {
    fn default() -> Self {
        Self::new(SpamFilterConfig::default())
    }
}

impl SpamFilter {
    pub fn new(config: SpamFilterConfig) -> Self {
        Self {
            enabled: true,
            config,
            activity: 0,
            senders: HashMap::new(),
            recent_texts: VecDeque::new(),
            recent_texts_start: 0,
            recent_trigrams: HashMap::new(),
            verdicts: HashMap::new(),
            verdict_order: VecDeque::new(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn config(&self) -> SpamFilterConfig {
        self.config
    }

    /// Replaces configuration and resets all sender/verdict/history state so new budgets start full.
    pub fn set_config(&mut self, config: SpamFilterConfig) {
        self.config = config;
        self.reset();
    }

    /// Forgets all tracked senders, verdicts, and repetition history.
    pub fn reset(&mut self) {
        self.senders.clear();
        self.recent_texts.clear();
        self.recent_texts_start = 0;
        self.recent_trigrams.clear();
        self.verdicts.clear();
        self.verdict_order.clear();
        self.activity = 0;
    }

    /// Returns whether `message_id` was previously judged as spam (without mutating state).
    pub fn was_hidden(&self, message_id: &str) -> bool {
        self.enabled && self.verdicts.get(message_id).is_some_and(|v| v.is_spam())
    }

    /// Evaluates one incoming public message at wall-clock `now_ms`.
    pub fn check(
        &mut self,
        sender_key: &str,
        message_id: &str,
        content: &str,
        timestamp_ms: i64,
        now_ms: i64,
        is_text: bool,
    ) -> SpamVerdict {
        if !self.enabled {
            return SpamVerdict::Allowed;
        }
        if let Some(&cached) = self.verdicts.get(message_id) {
            return cached;
        }

        let cfg = self.config;
        let oldest_trusted = now_ms.saturating_sub(cfg.max_backdate_ms.max(0));
        let clamped_time = timestamp_ms.clamp(oldest_trusted, now_ms);

        let mut state = self
            .senders
            .remove(sender_key)
            .unwrap_or_else(|| SenderState {
                rate: TokenBucketSchedule::new([
                    cfg.message_bucket,
                    cfg.character_bucket,
                    cfg.link_bucket,
                ]),
                history: VecDeque::new(),
                last_active: 0,
            });
        self.activity = self.activity.saturating_add(1);
        state.last_active = self.activity;
        state.rate.pull_back_future(now_ms);
        state.rate.prune(oldest_trusted);

        let rep = cfg.repetition;
        let normalized = if is_text {
            Some(normalize_text(content, rep.max_analyzed_length))
        } else {
            None
        };
        let fp = normalized
            .as_deref()
            .map(|norm| Self::make_fingerprint(norm, clamped_time, rep.max_compared_length));

        let verdict = if let (Some(norm), Some(fingerprint)) = (normalized.as_deref(), fp.as_ref())
        {
            if Self::has_repeated_characters(norm, &rep) {
                SpamVerdict::RepeatedCharacters
            } else if Self::repeats_history(&state, norm.len(), fingerprint, &rep) {
                SpamVerdict::RepeatedMessage
            } else if self.repeats_other_senders(sender_key, norm.len(), fingerprint, &rep) {
                SpamVerdict::RepeatedAcrossUsers
            } else {
                Self::admit_rate(&mut state, content, clamped_time, true)
            }
        } else {
            Self::admit_rate(&mut state, content, clamped_time, false)
        };

        if let (Some(norm), Some(fingerprint)) = (normalized, fp) {
            if rep.history_size > 0 {
                state.history.push_back(fingerprint.clone());
                while state.history.len() > rep.history_size {
                    state.history.pop_front();
                }
            }
            // Only record Allowed messages in the global cross-user pool so rejected spam
            // cannot poison honest users or flush out real cross-user Sybil history.
            if verdict == SpamVerdict::Allowed
                && norm.len() >= rep.cross_user_min_length
                && rep.cross_user_history_size > 0
            {
                self.remember_recent_text(
                    SharedEntry {
                        sender_key: sender_key.to_string(),
                        fingerprint,
                    },
                    rep.cross_user_history_size,
                );
            }
        }

        if cfg.max_tracked_senders > 0 {
            self.senders.insert(sender_key.to_string(), state);
            self.evict_senders_if_needed(cfg.max_tracked_senders);
        }
        self.remember_verdict(message_id, verdict, cfg.max_remembered_verdicts);
        verdict
    }

    fn has_repeated_characters(norm: &[u32], rep: &RepetitionConfig) -> bool {
        norm.len() >= rep.min_repeated_characters_length
            && self_similarity_reaches(norm, rep.repeated_characters_threshold)
    }

    fn make_fingerprint(norm: &[u32], time_ms: i64, max_compared: usize) -> Fingerprint {
        let compared = if norm.len() > max_compared {
            norm[..max_compared].to_vec()
        } else {
            norm.to_vec()
        };
        let tris = trigrams(&compared);
        Fingerprint {
            time_ms,
            text: compared,
            trigrams: tris,
        }
    }

    fn repeats_history(
        state: &SenderState,
        norm_len: usize,
        message: &Fingerprint,
        rep: &RepetitionConfig,
    ) -> bool {
        if norm_len < rep.min_repeated_message_length {
            return false;
        }
        let mut budget = ComparisonBudget {
            comparisons: usize::MAX,
            alignments: usize::MAX,
            positions: None,
        };
        let mut copies = 0usize;
        for earlier in &state.history {
            let overlap = trigram_overlap(&earlier.trigrams, &message.trigrams);
            if Self::is_near_copy(earlier, message, overlap, rep, &mut budget) {
                copies += 1;
                if copies > rep.allowed_repeats {
                    return true;
                }
            }
        }
        false
    }

    fn repeats_other_senders(
        &self,
        sender_key: &str,
        norm_len: usize,
        message: &Fingerprint,
        rep: &RepetitionConfig,
    ) -> bool {
        if norm_len < rep.cross_user_min_length || self.recent_texts.is_empty() {
            return false;
        }
        let mut budget = ComparisonBudget {
            comparisons: if rep.cross_user_max_comparisons == 0 {
                usize::MAX
            } else {
                rep.cross_user_max_comparisons
            },
            alignments: if rep.cross_user_max_alignments == 0 {
                usize::MAX
            } else {
                rep.cross_user_max_alignments
            },
            positions: None,
        };
        let mut matched_senders: std::collections::HashSet<&str> = std::collections::HashSet::new();

        if message.trigrams.is_empty() {
            for entry in self.recent_texts.iter().rev() {
                if budget.is_spent() {
                    break;
                }
                if entry.sender_key == sender_key
                    || matched_senders.contains(entry.sender_key.as_str())
                {
                    continue;
                }
                if Self::is_near_copy(&entry.fingerprint, message, 1.0, rep, &mut budget) {
                    matched_senders.insert(entry.sender_key.as_str());
                    if matched_senders.len() > rep.cross_user_allowed_repeats {
                        return true;
                    }
                }
            }
            return false;
        }

        // Accumulate shared-trigram counts from inverted index.
        let mut shared_counts: HashMap<usize, usize> = HashMap::new();
        for &tri in &message.trigrams {
            if let Some(seqs) = self.recent_trigrams.get(&tri) {
                for &seq in seqs {
                    *shared_counts.entry(seq).or_insert(0) += 1;
                }
            }
        }
        let mut candidates: Vec<(usize, usize)> = shared_counts.into_iter().collect();
        // Scan newest first (highest sequence number first) so real spam campaigns hit quickly.
        bitchat_wire::compact_sort_unstable_by(&mut candidates, |a, b| b.0.cmp(&a.0));

        for (seq, shared) in candidates {
            if budget.is_spent() {
                break;
            }
            let Some(idx) = seq.checked_sub(self.recent_texts_start) else {
                continue;
            };
            let Some(entry) = self.recent_texts.get(idx) else {
                continue;
            };
            if entry.sender_key == sender_key || matched_senders.contains(entry.sender_key.as_str())
            {
                continue;
            }
            let overlap = if entry.fingerprint.trigrams.is_empty() {
                1.0
            } else {
                shared as f64 / entry.fingerprint.trigrams.len().max(message.trigrams.len()) as f64
            };
            if Self::is_near_copy(&entry.fingerprint, message, overlap, rep, &mut budget) {
                matched_senders.insert(entry.sender_key.as_str());
                if matched_senders.len() > rep.cross_user_allowed_repeats {
                    return true;
                }
            }
        }
        false
    }

    fn is_near_copy(
        earlier: &Fingerprint,
        message: &Fingerprint,
        shared_trigrams: f64,
        rep: &RepetitionConfig,
        budget: &mut ComparisonBudget,
    ) -> bool {
        let time_delta = earlier.time_ms.abs_diff(message.time_ms);
        if rep.history_window_ms < 0 || time_delta > rep.history_window_ms as u64 {
            return false;
        }
        let a_len = earlier.text.len();
        let b_len = message.text.len();
        let longer = a_len.max(b_len);
        if longer == 0 {
            return false;
        }
        let shorter = a_len.min(b_len);
        if (shorter as f64 / longer as f64) < rep.repeated_message_similarity {
            return false;
        }
        if shared_trigrams < rep.min_shared_trigrams {
            return false;
        }
        budget.comparisons = budget.comparisons.saturating_sub(1);
        let positions = budget
            .positions
            .get_or_insert_with(|| char_positions(&message.text));
        let upper = alignment_upper_bound(
            &earlier.text,
            &message.text,
            positions,
            rep.max_alignment_peaks,
        );
        if (upper as f64 / longer as f64) < rep.repeated_message_similarity {
            return false;
        }
        budget.alignments = budget.alignments.saturating_sub(1);
        cross_similarity(
            &earlier.text,
            &message.text,
            rep.max_alignment_peaks,
            rep.min_peak_run,
        ) >= rep.repeated_message_similarity
    }

    fn admit_rate(
        state: &mut SenderState,
        content: &str,
        time_ms: i64,
        is_text: bool,
    ) -> SpamVerdict {
        let characters = if is_text {
            content.chars().count() as f64
        } else {
            0.0
        };
        let links = if is_text {
            count_links(content) as f64
        } else {
            0.0
        };
        match state.rate.try_admit(time_ms, [1.0, characters, links]) {
            None => SpamVerdict::Allowed,
            Some(0) => SpamVerdict::MessageRate,
            Some(1) => SpamVerdict::CharacterRate,
            Some(_) => SpamVerdict::LinkRate,
        }
    }

    fn remember_recent_text(&mut self, entry: SharedEntry, limit: usize) {
        let seq = self.recent_texts_start + self.recent_texts.len();
        for &tri in &entry.fingerprint.trigrams {
            self.recent_trigrams.entry(tri).or_default().push_back(seq);
        }
        self.recent_texts.push_back(entry);
        while self.recent_texts.len() > limit {
            if let Some(oldest) = self.recent_texts.pop_front() {
                for &tri in &oldest.fingerprint.trigrams {
                    if let Some(seqs) = self.recent_trigrams.get_mut(&tri) {
                        seqs.pop_front();
                        if seqs.is_empty() {
                            self.recent_trigrams.remove(&tri);
                        }
                    }
                }
                self.recent_texts_start += 1;
            }
        }
    }

    fn evict_senders_if_needed(&mut self, limit: usize) {
        if self.senders.len() <= limit {
            return;
        }
        let to_remove = self.senders.len() - limit;
        let mut by_activity: Vec<(u64, String)> = self
            .senders
            .iter()
            .map(|(k, v)| (v.last_active, k.clone()))
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut by_activity, |(a, ka), (b, kb)| {
            a.cmp(b).then_with(|| ka.cmp(kb))
        });
        for (_, key) in by_activity.into_iter().take(to_remove) {
            self.senders.remove(&key);
        }
    }

    fn remember_verdict(&mut self, message_id: &str, verdict: SpamVerdict, limit: usize) {
        if limit == 0 {
            return;
        }
        let key = message_id.to_string();
        if self.verdicts.insert(key.clone(), verdict).is_none() {
            self.verdict_order.push_back(key);
        }
        while self.verdicts.len() > limit {
            if let Some(oldest) = self.verdict_order.pop_front() {
                self.verdicts.remove(&oldest);
            } else {
                break;
            }
        }
    }
}
