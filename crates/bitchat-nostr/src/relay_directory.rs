use std::collections::{BTreeMap, HashSet};

use crate::policy::GeoRelayEntry;
use crate::relays::{is_disallowed_remote_host, parse_legacy_ipv4};

/// Strict anti-eclipse validation constants matching iOS `GeoRelayDirectoryValidationPolicy.live`.
pub const RELAY_DIRECTORY_MAX_BYTES: usize = 512 * 1024;
pub const RELAY_DIRECTORY_MAX_ROWS: usize = 5_000;
pub const RELAY_DIRECTORY_MAX_ENTRIES: usize = 5_000;
pub const RELAY_DIRECTORY_MIN_REMOTE_ENTRIES: usize = 50;
pub const RELAY_DIRECTORY_MIN_LOCAL_ENTRIES: usize = 1;
pub const RELAY_DIRECTORY_MIN_RETAINED_FRACTION: f64 = 0.5;

#[derive(Debug, Clone, PartialEq)]
pub struct RelayDirectoryValidationPolicy {
    pub max_bytes: usize,
    pub max_rows: usize,
    pub max_entries: usize,
    pub min_entries: usize,
    pub min_retained_fraction: f64,
    pub allow_onion: bool,
}

impl RelayDirectoryValidationPolicy {
    /// Strict live-remote policy (matches iOS `GeoRelayDirectoryValidationPolicy.live`):
    /// 512 KiB max, 5,000 rows/entries max, at least 50 entries, >= 50% exact baseline retention.
    pub fn live_remote() -> Self {
        Self {
            max_bytes: RELAY_DIRECTORY_MAX_BYTES,
            max_rows: RELAY_DIRECTORY_MAX_ROWS,
            max_entries: RELAY_DIRECTORY_MAX_ENTRIES,
            min_entries: RELAY_DIRECTORY_MIN_REMOTE_ENTRIES,
            min_retained_fraction: RELAY_DIRECTORY_MIN_RETAINED_FRACTION,
            allow_onion: false,
        }
    }

    /// Strict local-cache / bundled-asset policy (same all-or-nothing syntax/host/coord/conflict
    /// rules, with `min_entries = 1` and no baseline retention requirement).
    pub fn local_cache() -> Self {
        Self {
            max_bytes: RELAY_DIRECTORY_MAX_BYTES,
            max_rows: RELAY_DIRECTORY_MAX_ROWS,
            max_entries: RELAY_DIRECTORY_MAX_ENTRIES,
            min_entries: RELAY_DIRECTORY_MIN_LOCAL_ENTRIES,
            min_retained_fraction: 0.0,
            allow_onion: false,
        }
    }
}

impl Default for RelayDirectoryValidationPolicy {
    fn default() -> Self {
        Self::live_remote()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RelayDirectoryError {
    #[error("relay directory CSV is empty")]
    Empty,
    #[error("relay directory CSV exceeds maximum byte limit")]
    ExceedsMaxBytes,
    #[error("relay directory CSV is not valid UTF-8")]
    InvalidUtf8,
    #[error("relay directory CSV must not begin with a UTF-8 BOM")]
    ContainsUtf8Bom,
    #[error("relay directory CSV exceeds maximum row count")]
    TooManyRows,
    #[error("relay directory CSV header is invalid")]
    InvalidHeader,
    #[error("relay directory CSV row is malformed")]
    MalformedRow,
    #[error("relay directory CSV contains an invalid or disallowed relay address")]
    InvalidRelayAddress,
    #[error("relay directory CSV contains invalid or out-of-range coordinates")]
    InvalidCoordinates,
    #[error("relay directory CSV contains conflicting coordinates for the same relay host")]
    ConflictingCoordinates,
    #[error("relay directory CSV exceeds maximum unique entry count")]
    TooManyEntries,
    #[error("relay directory CSV has fewer entries than required minimum")]
    TooFewEntries,
    #[error("relay directory retention fraction must be finite and within [0.0, 1.0]")]
    InvalidRetentionPolicy,
    #[error("relay directory CSV fails anti-eclipse baseline retention threshold")]
    RetentionBelowThreshold,
}

/// Strictly validates and canonicalizes a single relay address from a geo-relay directory CSV
/// (matching iOS `GeoRelayDirectory.validatedDirectoryAddress`).
///
/// Rules:
/// - Printable ASCII (`0x20..=0x7E`) only (blocks IDN/Unicode homoglyphs & BiDi controls).
/// - Optional scheme `wss://` or `https://` ONLY (rejects `ws://`, `http://`, etc.).
/// - Strips at most one trailing `/`; rejects paths, userinfo (`@`), queries (`?`), fragments (`#`),
///   and whitespace.
/// - Optional `:port` (`1..=65_535`, ASCII digits only).
/// - Lowercased host `1..=253` bytes, no trailing `.`, `>= 2` RFC 1123 labels (`[a-z0-9-]`,
///   `1..=63` chars, no leading/trailing `-`), NOT all-numeric labels, not a legacy/standard IPv4
///   literal, passes `!is_disallowed_remote_host`, blocks `.onion` unless `allow_onion`.
/// - Returns canonical `"wss://<host>"` (default port 443 omitted) or `"wss://<host>:<port>"`.
pub fn validate_directory_relay_address(raw: &str, allow_onion: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return None;
    }

    let without_scheme = if let Some((scheme, rest)) = trimmed.split_once("://") {
        let lower_scheme = scheme.to_ascii_lowercase();
        if lower_scheme != "wss" && lower_scheme != "https" {
            return None;
        }
        rest
    } else {
        trimmed
    };

    let without_trailing_slash = without_scheme.strip_suffix('/').unwrap_or(without_scheme);
    if without_trailing_slash.is_empty()
        || without_trailing_slash
            .bytes()
            .any(|b| matches!(b, b'/' | b'@' | b'?' | b'#' | b' ' | b'\t' | b'[' | b']'))
    {
        return None;
    }

    let (host_raw, port_opt): (&str, Option<u16>) = if let Some((h, p_str)) =
        without_trailing_slash.split_once(':')
    {
        // Reject multiple colons (e.g. IPv6 literals) or non-digit ports.
        if p_str.is_empty() || p_str.contains(':') || !p_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port = p_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        (h, Some(port))
    } else {
        (without_trailing_slash, None)
    };

    let host = host_raw.to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || host.ends_with('.') || host.starts_with('.') {
        return None;
    }
    if host.ends_with(".onion") && !allow_onion {
        return None;
    }
    if is_disallowed_remote_host(&host) || parse_legacy_ipv4(&host).is_some() {
        return None;
    }

    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    if labels
        .iter()
        .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
    {
        // Reject dotted numeric IPv4 literals even if globally routable (directory requires DNS names).
        return None;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }

    match port_opt {
        Some(443) | None => Some(format!("wss://{host}")),
        Some(port) => Some(format!("wss://{host}:{port}")),
    }
}

fn parse_strict_coordinate(raw: &str, min: f64, max: f64) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.is_ascii() {
        return None;
    }
    // Reject underscores, hex, or non-standard float strings (`NaN`, `inf`).
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.' | b'e' | b'E'))
    {
        return None;
    }
    let val = trimmed.parse::<f64>().ok()?;
    if !val.is_finite() || val < min || val > max {
        return None;
    }
    // Normalize -0.0 to 0.0 for deterministic bit equality in retention checks.
    Some(if val == 0.0 { 0.0 } else { val })
}

fn canonical_coord_bits(val: f64) -> u64 {
    let norm = if val == 0.0 { 0.0 } else { val };
    norm.to_bits()
}

/// All-or-nothing strict anti-eclipse CSV validator for `nostr_relays.csv` / `online_relays_gps.csv`.
///
/// Any single invalid header, malformed row, disallowed/invalid address, out-of-range coordinate,
/// or conflicting-coordinate duplicate rejects the entire CSV.
pub fn validate_relay_directory_csv(
    csv_bytes: &[u8],
    policy: &RelayDirectoryValidationPolicy,
    baseline: Option<&[GeoRelayEntry]>,
) -> Result<Vec<GeoRelayEntry>, RelayDirectoryError> {
    if csv_bytes.is_empty() {
        return Err(RelayDirectoryError::Empty);
    }
    if csv_bytes.len() > policy.max_bytes {
        return Err(RelayDirectoryError::ExceedsMaxBytes);
    }
    if !policy.min_retained_fraction.is_finite()
        || policy.min_retained_fraction < 0.0
        || policy.min_retained_fraction > 1.0
    {
        return Err(RelayDirectoryError::InvalidRetentionPolicy);
    }

    let text = std::str::from_utf8(csv_bytes).map_err(|_| RelayDirectoryError::InvalidUtf8)?;
    if text.starts_with('\u{FEFF}') {
        return Err(RelayDirectoryError::ContainsUtf8Bom);
    }

    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return Err(RelayDirectoryError::Empty);
    }
    let data_lines = &lines[1..];
    if data_lines.len() > policy.max_rows {
        return Err(RelayDirectoryError::TooManyRows);
    }

    let header_cols: Vec<String> = lines[0]
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let valid_header = header_cols.as_slice() == ["relay url", "latitude", "longitude"]
        || header_cols.as_slice() == ["relay url", "lat", "lon"];
    if !valid_header {
        return Err(RelayDirectoryError::InvalidHeader);
    }

    let mut entries_by_url: BTreeMap<String, (f64, f64)> = BTreeMap::new();
    for line in data_lines {
        let cols: Vec<&str> = line.split(',').collect();
        if cols.len() != 3 {
            return Err(RelayDirectoryError::MalformedRow);
        }
        let url = validate_directory_relay_address(cols[0], policy.allow_onion)
            .ok_or(RelayDirectoryError::InvalidRelayAddress)?;
        let lat = parse_strict_coordinate(cols[1], -90.0, 90.0)
            .ok_or(RelayDirectoryError::InvalidCoordinates)?;
        let lon = parse_strict_coordinate(cols[2], -180.0, 180.0)
            .ok_or(RelayDirectoryError::InvalidCoordinates)?;

        if let Some(&(existing_lat, existing_lon)) = entries_by_url.get(&url) {
            if canonical_coord_bits(existing_lat) != canonical_coord_bits(lat)
                || canonical_coord_bits(existing_lon) != canonical_coord_bits(lon)
            {
                return Err(RelayDirectoryError::ConflictingCoordinates);
            }
            continue;
        }
        if entries_by_url.len() >= policy.max_entries {
            return Err(RelayDirectoryError::TooManyEntries);
        }
        entries_by_url.insert(url, (lat, lon));
    }

    if entries_by_url.len() < policy.min_entries {
        return Err(RelayDirectoryError::TooFewEntries);
    }

    let parsed: Vec<GeoRelayEntry> = entries_by_url
        .into_iter()
        .map(|(url, (latitude, longitude))| GeoRelayEntry {
            url,
            latitude,
            longitude,
        })
        .collect();

    if let Some(base) = baseline {
        if !meets_retention_threshold(&parsed, base, policy.min_retained_fraction) {
            return Err(RelayDirectoryError::RetentionBelowThreshold);
        }
    }

    Ok(parsed)
}

/// Default 3-day anti-eclipse hold window before adopting a completely disjoint remote relay list.
pub const RELAY_DIRECTORY_HOLD_PERIOD_MS: i64 = 3 * 24 * 60 * 60 * 1_000;

/// Previously observed remote relay directory held pending anti-eclipse stabilization.
#[derive(Debug, Clone, PartialEq)]
pub struct HeldRelayDirectory {
    pub relays: Vec<GeoRelayEntry>,
    pub since_ms: i64,
}

/// Decision for a newly fetched remote relay directory CSV under the 3-day anti-eclipse hold rule.
#[derive(Debug, Clone, PartialEq)]
pub enum RemoteRelayDirectoryDecision {
    Accept(Vec<GeoRelayEntry>),
    Hold {
        relays: Vec<GeoRelayEntry>,
        since_ms: i64,
    },
    Reject,
}

/// Returns `true` iff `parsed` retains at least `ceil(baseline_unique * min_retained_fraction)`
/// exact `(url, lat, lon)` entries from `baseline` (empty baseline or `<= 0.0` always passes).
pub fn meets_retention_threshold(
    parsed: &[GeoRelayEntry],
    baseline: &[GeoRelayEntry],
    min_retained_fraction: f64,
) -> bool {
    if !min_retained_fraction.is_finite() {
        return false;
    }
    if baseline.is_empty() || min_retained_fraction <= 0.0 {
        return true;
    }
    let base_set: HashSet<(&str, u64, u64)> = baseline
        .iter()
        .map(|e| {
            (
                e.url.as_str(),
                canonical_coord_bits(e.latitude),
                canonical_coord_bits(e.longitude),
            )
        })
        .collect();
    let required = ((base_set.len() as f64) * min_retained_fraction).ceil() as usize;
    let parsed_set: HashSet<(&str, u64, u64)> = parsed
        .iter()
        .map(|e| {
            (
                e.url.as_str(),
                canonical_coord_bits(e.latitude),
                canonical_coord_bits(e.longitude),
            )
        })
        .collect();
    let overlap = parsed_set.iter().filter(|k| base_set.contains(*k)).count();
    overlap >= required
}

/// Pure clock/elapsed helper for the anti-eclipse hold window:
/// returns `true` iff `since_ms <= now_ms` and `now_ms - since_ms >= hold_period_ms.max(0)`.
pub const fn relay_directory_hold_elapsed(since_ms: i64, now_ms: i64, hold_period_ms: i64) -> bool {
    if since_ms > now_ms {
        return false;
    }
    let required = if hold_period_ms < 0 {
        0i128
    } else {
        hold_period_ms as i128
    };
    (now_ms as i128) - (since_ms as i128) >= required
}

/// Decides whether a fetched remote relay directory CSV should be immediately accepted, held for
/// the anti-eclipse hold period (default 3 days), or rejected.
///
/// - Invalid CSVs are always `Reject` (never held).
/// - If `trusted_baselines` has no non-empty lists or ANY baseline meets retention -> `Accept`.
/// - Otherwise checks `held`: if `held.since_ms <= now_ms`, `!held.relays.is_empty()`, and
///   `parsed` meets retention against `held.relays`:
///   - If elapsed `>= hold_period_ms` -> `Accept`.
///   - Else -> `Hold { relays: parsed, since_ms: held.since_ms }`.
/// - Otherwise (no held list, clock setback, or unrelated list) -> `Hold { relays: parsed, since_ms: now_ms }`.
pub fn decide_remote_relay_directory_csv(
    csv_bytes: &[u8],
    policy: &RelayDirectoryValidationPolicy,
    trusted_baselines: &[Vec<GeoRelayEntry>],
    held: Option<&HeldRelayDirectory>,
    now_ms: i64,
    hold_period_ms: i64,
) -> RemoteRelayDirectoryDecision {
    let Ok(parsed) = validate_relay_directory_csv(csv_bytes, policy, None) else {
        return RemoteRelayDirectoryDecision::Reject;
    };

    let non_empty_baselines: Vec<&[GeoRelayEntry]> = trusted_baselines
        .iter()
        .filter(|b| !b.is_empty())
        .map(Vec::as_slice)
        .collect();
    if non_empty_baselines.is_empty()
        || non_empty_baselines
            .iter()
            .any(|b| meets_retention_threshold(&parsed, b, policy.min_retained_fraction))
    {
        return RemoteRelayDirectoryDecision::Accept(parsed);
    }

    if let Some(h) = held {
        if h.since_ms <= now_ms
            && !h.relays.is_empty()
            && meets_retention_threshold(&parsed, &h.relays, policy.min_retained_fraction)
        {
            if relay_directory_hold_elapsed(h.since_ms, now_ms, hold_period_ms) {
                return RemoteRelayDirectoryDecision::Accept(parsed);
            }
            // Keep the original held anchor list while `since_ms` is preserved so incremental
            // 50%-overlap ("Ship of Theseus") replacements cannot bypass the 3-day hold window.
            return RemoteRelayDirectoryDecision::Hold {
                relays: h.relays.clone(),
                since_ms: h.since_ms,
            };
        }
    }

    RemoteRelayDirectoryDecision::Hold {
        relays: parsed,
        since_ms: now_ms,
    }
}

#[cfg(test)]
mod hold_tests {
    use super::*;

    fn csv_for(prefix: &str, count: usize) -> Vec<u8> {
        let mut s = String::from("Relay URL,Latitude,Longitude\n");
        for i in 0..count {
            s.push_str(&format!(
                "{prefix}-{i}.example.org,{}.0,{}.0\n",
                i % 60,
                i % 120
            ));
        }
        s.into_bytes()
    }

    #[test]
    fn anti_eclipse_hold_accepts_after_3_days_and_resets_on_clock_setback_or_unrelated() {
        let policy = RelayDirectoryValidationPolicy::live_remote();
        let count = RELAY_DIRECTORY_MIN_REMOTE_ENTRIES;
        let baseline = validate_relay_directory_csv(&csv_for("old", count), &policy, None).unwrap();
        let disjoint_csv = csv_for("new", count);
        let t0 = 1_700_000_000_000i64;

        // First sight of disjoint list -> Hold starting at t0.
        let d1 = decide_remote_relay_directory_csv(
            &disjoint_csv,
            &policy,
            std::slice::from_ref(&baseline),
            None,
            t0,
            RELAY_DIRECTORY_HOLD_PERIOD_MS,
        );
        let held = match d1 {
            RemoteRelayDirectoryDecision::Hold { relays, since_ms } => {
                assert_eq!(since_ms, t0);
                HeldRelayDirectory { relays, since_ms }
            }
            other => panic!("expected Hold, got {other:?}"),
        };

        // 1 ms before 3 days -> still Hold with original since_ms.
        let d2 = decide_remote_relay_directory_csv(
            &disjoint_csv,
            &policy,
            std::slice::from_ref(&baseline),
            Some(&held),
            t0 + RELAY_DIRECTORY_HOLD_PERIOD_MS - 1,
            RELAY_DIRECTORY_HOLD_PERIOD_MS,
        );
        assert!(matches!(
            d2,
            RemoteRelayDirectoryDecision::Hold { since_ms, .. } if since_ms == t0
        ));

        // Clock setback restarts wait at now_ms.
        let d_back = decide_remote_relay_directory_csv(
            &disjoint_csv,
            &policy,
            std::slice::from_ref(&baseline),
            Some(&held),
            t0 - 1_000,
            RELAY_DIRECTORY_HOLD_PERIOD_MS,
        );
        assert!(matches!(
            d_back,
            RemoteRelayDirectoryDecision::Hold { since_ms, .. } if since_ms == t0 - 1_000
        ));

        // Unrelated candidate replaces held list and restarts timer at now_ms.
        let unrelated_csv = csv_for("other", count);
        let d_unrelated = decide_remote_relay_directory_csv(
            &unrelated_csv,
            &policy,
            std::slice::from_ref(&baseline),
            Some(&held),
            t0 + RELAY_DIRECTORY_HOLD_PERIOD_MS,
            RELAY_DIRECTORY_HOLD_PERIOD_MS,
        );
        assert!(matches!(
            d_unrelated,
            RemoteRelayDirectoryDecision::Hold { since_ms, .. }
                if since_ms == t0 + RELAY_DIRECTORY_HOLD_PERIOD_MS
        ));

        // Exactly 3 days elapsed -> Accept!
        let d3 = decide_remote_relay_directory_csv(
            &disjoint_csv,
            &policy,
            std::slice::from_ref(&baseline),
            Some(&held),
            t0 + RELAY_DIRECTORY_HOLD_PERIOD_MS,
            RELAY_DIRECTORY_HOLD_PERIOD_MS,
        );
        assert!(matches!(d3, RemoteRelayDirectoryDecision::Accept(ref r) if r.len() == count));

        // Invalid CSV is ALWAYS Rejected, never held.
        assert_eq!(
            decide_remote_relay_directory_csv(
                b"not a valid csv",
                &policy,
                std::slice::from_ref(&baseline),
                Some(&held),
                t0 + RELAY_DIRECTORY_HOLD_PERIOD_MS,
                RELAY_DIRECTORY_HOLD_PERIOD_MS,
            ),
            RemoteRelayDirectoryDecision::Reject
        );
    }
}
