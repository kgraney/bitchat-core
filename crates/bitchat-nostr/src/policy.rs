//! Higher-level Nostr protocol policies shared between Android and iOS:
//! - Geo-relay directory CSV parsing, canonical URL normalization, Haversine selection
//! - Saturating exponential relay reconnect backoff schedule
//! - NIP-17 DM rumor & gift-wrap timestamp receive windows
//! - Kind-10050 DM relay list publisher digest & update builder
//! - Bounded fail-closed verified-event admission filter

use std::collections::{HashSet, VecDeque};

use sha2::{Digest, Sha256};

use crate::error::NostrError;
use crate::event::NostrEvent;
use crate::geohash::{decode_center, is_valid_geohash};
use crate::keys::derive_xonly_public_key_hex;
use crate::protocol::create_dm_relay_list_event;
use crate::relays::normalize_relay_url;

// --- Relay reconnect backoff constants ---
pub const RELAY_INITIAL_BACKOFF_MS: u64 = 1_000;
pub const RELAY_MAX_BACKOFF_MS: u64 = 300_000;
pub const RELAY_SATURATION_ATTEMPTS: u32 = 10;

// --- NIP-17 DM timestamp window constants (seconds) ---
pub const DM_SUBSCRIBE_LOOKBACK_SECS: i64 = 172_800; // 48h
pub const DM_MAX_CLOCK_SKEW_SECS: i64 = 900; // 15m
pub const DM_GIFT_WRAP_RANDOMIZATION_SECS: i64 = 172_800; // 48h
pub const DM_GIFT_WRAP_MAX_AGE_SECS: i64 =
    DM_GIFT_WRAP_RANDOMIZATION_SECS + DM_SUBSCRIBE_LOOKBACK_SECS + DM_MAX_CLOCK_SKEW_SECS; // 346_500s

pub const MAX_DM_RELAYS: usize = 8;
pub const DEFAULT_VERIFIED_EVENT_FILTER_CAPACITY: usize = 20_000;

/// Geographic Nostr relay directory entry (`nostr_relays.csv`).
#[derive(Debug, Clone, PartialEq)]
pub struct GeoRelayEntry {
    pub url: String,
    pub latitude: f64,
    pub longitude: f64,
}

/// Great-circle Haversine distance in meters (`R = 6,371,000 m`).
pub fn haversine_meters(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    const EARTH_RADIUS_M: f64 = 6_371_000.0;
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let a = (d_lat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (d_lon / 2.0).sin().powi(2);
    let c = 2.0 * a.sqrt().atan2((1.0 - a).max(0.0).sqrt());
    EARTH_RADIUS_M * c
}

/// Directory-level canonical relay URL normalization matching Android `RelayDirectory.normalizeRelayUrl`
/// and iOS `GeoRelayDirectory`:
/// - Prepends `wss://` when no scheme is present
/// - Lowercases scheme and host (preserving Unicode hosts and non-root path/query case)
/// - Strips default port (`:443` for `wss`, `:80` for `ws`) and lone trailing `/` path
pub fn canonical_directory_relay_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("wss://{trimmed}")
    };
    let Some((scheme_raw, after_scheme)) = with_scheme.split_once("://") else {
        return with_scheme;
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    let path_start = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority_raw = &after_scheme[..path_start];
    let rest = &after_scheme[path_start..];

    let without_fragment = rest.split_once('#').map_or(rest, |(before, _)| before);
    let (raw_path, query_part) = match without_fragment.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_fragment, None),
    };
    let path_part = if raw_path == "/" { "" } else { raw_path };

    // Split host and optional port from authority (handles bracketed IPv6).
    let (host_raw, port_opt): (&str, Option<u16>) = if authority_raw.starts_with('[') {
        if let Some(close) = authority_raw.find(']') {
            let h = &authority_raw[..=close];
            let port = authority_raw[close + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok());
            (h, port)
        } else {
            (authority_raw, None)
        }
    } else if let Some((h, p_str)) = authority_raw.rsplit_once(':') {
        if let Ok(port) = p_str.parse::<u16>() {
            (h, Some(port))
        } else {
            (authority_raw, None)
        }
    } else {
        (authority_raw, None)
    };

    let host_lower = host_raw.to_lowercase();
    let include_port = match port_opt {
        Some(443) if scheme == "wss" => false,
        Some(80) if scheme == "ws" => false,
        Some(_) => true,
        None => false,
    };

    let mut out = format!("{scheme}://{host_lower}");
    if include_port {
        if let Some(p) = port_opt {
            out.push(':');
            out.push_str(&p.to_string());
        }
    }
    out.push_str(path_part);
    if let Some(q) = query_part {
        out.push('?');
        out.push_str(q);
    }
    out
}

fn relay_sort_key(url: &str) -> &str {
    let after = url.split_once("://").map_or(url, |(_, rest)| rest);
    after.split('/').next().unwrap_or(after)
}

/// Parses a `nostr_relays.csv` body into deduplicated [`GeoRelayEntry`] records.
pub fn parse_relay_directory_csv(csv: &str) -> Vec<GeoRelayEntry> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for line in csv.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.to_ascii_lowercase().starts_with("relay url") {
            continue;
        }
        let mut parts = trimmed.split(',');
        let (Some(raw_url), Some(raw_lat), Some(raw_lon)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let url = canonical_directory_relay_url(raw_url);
        let Ok(lat) = raw_lat.trim().parse::<f64>() else {
            continue;
        };
        let Ok(lon) = raw_lon.trim().parse::<f64>() else {
            continue;
        };
        if url.is_empty() || !lat.is_finite() || !lon.is_finite() {
            continue;
        }
        if seen.insert(url.clone()) {
            result.push(GeoRelayEntry {
                url,
                latitude: lat,
                longitude: lon,
            });
        }
    }
    result
}

/// Selects up to `count` closest deduplicated relay URLs to `(lat, lon)`, breaking ties
/// deterministically by authority sort key (identical on iOS & Android).
pub fn select_closest_relays(
    entries: &[GeoRelayEntry],
    lat: f64,
    lon: f64,
    count: usize,
) -> Vec<String> {
    if entries.is_empty() || count == 0 {
        return Vec::new();
    }
    let mut ranked: Vec<(f64, &GeoRelayEntry)> = entries
        .iter()
        .map(|e| (haversine_meters(lat, lon, e.latitude, e.longitude), e))
        .collect();
    bitchat_wire::compact_sort_unstable_by(&mut ranked, |(da, a), (db, b)| {
        da.total_cmp(db)
            .then_with(|| relay_sort_key(&a.url).cmp(relay_sort_key(&b.url)))
    });
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(count.min(ranked.len()));
    for (_, entry) in ranked {
        if !entry.url.is_empty() && seen.insert(entry.url.clone()) {
            out.push(entry.url.clone());
            if out.len() == count {
                break;
            }
        }
    }
    out
}

/// Selects up to `count` closest relays to the center of a valid base32 `geohash`.
/// Returns empty when `geohash` is empty or malformed.
pub fn select_closest_relays_for_geohash(
    entries: &[GeoRelayEntry],
    geohash: &str,
    count: usize,
) -> Vec<String> {
    if !is_valid_geohash(geohash) {
        return Vec::new();
    }
    let center = decode_center(geohash);
    select_closest_relays(entries, center.lat, center.lon, count)
}

// ---------------------------------------------------------------------------
// Relay Reconnect Backoff Policy
// ---------------------------------------------------------------------------

/// Attempt number to record after a disconnect/failure at `previous_attempts`,
/// saturating at `RELAY_SATURATION_ATTEMPTS` (10).
pub fn relay_reconnect_next_attempt(previous_attempts: i32) -> u32 {
    let clamped = previous_attempts.max(0) as u32;
    clamped.saturating_add(1).min(RELAY_SATURATION_ATTEMPTS)
}

/// Exponential backoff delay (ms) for 1-based `attempt`, saturating at `RELAY_MAX_BACKOFF_MS` (300 s).
pub fn relay_reconnect_backoff_ms(attempt: i32) -> u64 {
    let step = attempt.max(1) as u32;
    let shift = (step - 1).min(20);
    let exp = RELAY_INITIAL_BACKOFF_MS.saturating_mul(1u64 << shift);
    exp.min(RELAY_MAX_BACKOFF_MS)
}

// ---------------------------------------------------------------------------
// NIP-17 DM Timestamp Policy
// ---------------------------------------------------------------------------

/// Subscription `since` cutoff (ms) for kind-1059 gift wraps (`now_millis - 346,500,000`).
pub fn dm_gift_wrap_since_millis(now_millis: i64) -> i64 {
    now_millis.saturating_sub(DM_GIFT_WRAP_MAX_AGE_SECS * 1_000)
}

/// Accepts an inner rumor `created_at` inside `[now - lookback - skew, now + skew]`.
pub fn is_plausible_rumor_timestamp(ts_secs: i64, now_secs: i64) -> bool {
    let age = i128::from(now_secs) - i128::from(ts_secs);
    age >= -i128::from(DM_MAX_CLOCK_SKEW_SECS)
        && age <= i128::from(DM_SUBSCRIBE_LOOKBACK_SECS + DM_MAX_CLOCK_SKEW_SECS)
}

/// Accepts an outer gift-wrap `created_at` inside `[now - DM_GIFT_WRAP_MAX_AGE_SECS, now + 2 * skew]`.
pub fn is_acceptable_gift_wrap_timestamp(created_at_secs: i64, now_secs: i64) -> bool {
    let age = i128::from(now_secs) - i128::from(created_at_secs);
    let future = i128::from(DM_MAX_CLOCK_SKEW_SECS) * 2;
    age >= -future && age <= i128::from(DM_GIFT_WRAP_MAX_AGE_SECS)
}

// ---------------------------------------------------------------------------
// Kind-10050 DM Relay List Publisher Helpers
// ---------------------------------------------------------------------------

/// Deterministic SHA-256 digest of `"<lower(pubkey_hex)>|<relays.join(',')>"`.
pub fn dm_relay_list_digest(pubkey_hex: &str, normalized_relays: &[String]) -> String {
    let payload = format!(
        "{}|{}",
        pubkey_hex.to_ascii_lowercase(),
        normalized_relays.join(",")
    );
    hex::encode(Sha256::digest(payload.as_bytes()))
}

/// Result of [`build_dm_relay_list_update`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmRelayListUpdate {
    pub event: NostrEvent,
    pub digest: String,
}

/// Builds a signed kind-10050 DM relay list update event and digest, or returns `Ok(None)`
/// when `allow_publish` is false, no valid public `wss://` relays exist, or `last_digest` matches.
pub fn build_dm_relay_list_update(
    sender_private_key_hex: &str,
    relays: &[String],
    allow_publish: bool,
    last_digest: Option<&str>,
    now_unix_secs: i64,
) -> Result<Option<DmRelayListUpdate>, NostrError> {
    if !allow_publish {
        return Ok(None);
    }
    let mut normalized = Vec::new();
    for raw in relays {
        if let Some(norm) = normalize_relay_url(raw, None) {
            if norm.starts_with("wss://") && !normalized.contains(&norm) {
                normalized.push(norm);
                if normalized.len() >= MAX_DM_RELAYS {
                    break;
                }
            }
        }
    }
    if normalized.is_empty() {
        return Ok(None);
    }
    let pubkey_hex = derive_xonly_public_key_hex(sender_private_key_hex)?;
    let digest = dm_relay_list_digest(&pubkey_hex, &normalized);
    if last_digest == Some(digest.as_str()) {
        return Ok(None);
    }
    let event = create_dm_relay_list_event(&normalized, sender_private_key_hex, now_unix_secs)?;
    Ok(Some(DmRelayListUpdate { event, digest }))
}

// ---------------------------------------------------------------------------
// Fail-Closed Verified Event Filter
// ---------------------------------------------------------------------------

/// Bounded, fail-closed admission filter for observe-only Nostr subscriptions.
///
/// Every distinct event is verified once via `NostrEvent::verify_signature()`. Repeats of
/// an admitted ID are dropped immediately; failed/forged events are NEVER remembered so an
/// attacker cannot poison the dedup slot before the genuine event arrives.
#[derive(Debug, Clone)]
pub struct VerifiedEventFilter {
    capacity: usize,
    admitted_set: HashSet<String>,
    admitted_order: VecDeque<String>,
}

impl Default for VerifiedEventFilter {
    fn default() -> Self {
        Self::new(DEFAULT_VERIFIED_EVENT_FILTER_CAPACITY)
    }
}

impl VerifiedEventFilter {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            admitted_set: HashSet::with_capacity(cap.min(256)),
            admitted_order: VecDeque::with_capacity(cap.min(256)),
        }
    }

    /// Returns `true` iff `event` has not been seen yet AND passes Schnorr signature & ID checks.
    pub fn admit(&mut self, event: &NostrEvent) -> bool {
        if self.admitted_set.contains(&event.id) {
            return false;
        }
        if !event.verify_signature() {
            return false;
        }
        self.admitted_set.insert(event.id.clone());
        self.admitted_order.push_back(event.id.clone());
        while self.admitted_order.len() > self.capacity {
            if let Some(oldest) = self.admitted_order.pop_front() {
                self.admitted_set.remove(&oldest);
            }
        }
        true
    }

    pub fn clear(&mut self) {
        self.admitted_set.clear();
        self.admitted_order.clear();
    }

    pub fn len(&self) -> usize {
        self.admitted_set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.admitted_set.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_keypair;

    #[test]
    fn relay_directory_url_normalization_csv_and_selection() {
        assert_eq!(
            canonical_directory_relay_url("Relay.Example.com:443/"),
            "wss://relay.example.com"
        );
        assert_eq!(
            canonical_directory_relay_url("WSS://RELAY.EXAMPLE.COM:443"),
            "wss://relay.example.com"
        );
        assert_eq!(
            canonical_directory_relay_url("wss://relay.example.com:8443/"),
            "wss://relay.example.com:8443"
        );
        assert_eq!(
            canonical_directory_relay_url("ws://relay.example.com:80/"),
            "ws://relay.example.com"
        );
        assert_eq!(
            canonical_directory_relay_url("wss://relay.example.com/nostr/"),
            "wss://relay.example.com/nostr/"
        );
        assert_eq!(
            canonical_directory_relay_url("WSS://Rélay.Example/Feed?channel=AbC"),
            "wss://rélay.example/Feed?channel=AbC"
        );

        let csv = "Relay URL,Latitude,Longitude\nrelay.example.com,37.77,-122.41\nwss://RELAY.EXAMPLE.COM:443/,37.77,-122.41\nrelay.other.com,37.77,-122.41\n";
        let parsed = parse_relay_directory_csv(csv);
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            select_closest_relays(&parsed, 37.77, -122.41, 2),
            vec!["wss://relay.example.com", "wss://relay.other.com"]
        );
        assert!(select_closest_relays_for_geohash(&parsed, "invalid!", 2).is_empty());
    }

    #[test]
    fn nip17_timestamp_contract_vectors_and_reconnect_backoff() {
        let now = 1_700_000_000i64;
        assert_eq!(dm_gift_wrap_since_millis(now * 1_000), 1_699_653_500_000);
        assert!(is_plausible_rumor_timestamp(1_699_826_300, now));
        assert!(!is_plausible_rumor_timestamp(1_699_826_299, now));
        assert!(is_plausible_rumor_timestamp(1_700_000_900, now));
        assert!(!is_plausible_rumor_timestamp(1_700_000_901, now));
        assert!(is_acceptable_gift_wrap_timestamp(1_699_653_500, now));
        assert!(!is_acceptable_gift_wrap_timestamp(1_699_653_499, now));
        assert!(is_acceptable_gift_wrap_timestamp(1_700_001_800, now));
        assert!(!is_acceptable_gift_wrap_timestamp(1_700_001_801, now));

        assert_eq!(relay_reconnect_next_attempt(-5), 1);
        assert_eq!(relay_reconnect_backoff_ms(1), 1_000);
        assert_eq!(relay_reconnect_backoff_ms(2), 2_000);
        assert_eq!(relay_reconnect_backoff_ms(10), 300_000);
        assert_eq!(relay_reconnect_backoff_ms(i32::MAX), 300_000);
    }

    #[test]
    fn verified_event_filter_never_poisons_on_forged_copy() {
        let kp = generate_keypair().unwrap();
        let priv_bytes = hex::decode(&kp.private_key_hex).unwrap();
        let genuine = NostrEvent::new(
            kp.public_key_hex.clone(),
            1_800_000_000,
            20_001,
            vec![vec!["g".into(), "u0".into()]],
            "",
        )
        .sign(&priv_bytes)
        .unwrap();

        let mut forged = genuine.clone();
        forged.pubkey = "00".repeat(32);

        let mut filter = VerifiedEventFilter::new(4);
        assert!(!filter.admit(&forged));
        assert!(filter.admit(&genuine));
        assert!(!filter.admit(&genuine));
    }

    #[test]
    fn dm_relay_list_update_dedups_by_digest() {
        let kp = generate_keypair().unwrap();
        let relays = vec![
            "wss://relay-one.example.org".into(),
            "wss://relay-two.example.org".into(),
        ];
        let u1 =
            build_dm_relay_list_update(&kp.private_key_hex, &relays, true, None, 1_700_000_000)
                .unwrap()
                .unwrap();
        assert!(build_dm_relay_list_update(
            &kp.private_key_hex,
            &relays,
            true,
            Some(&u1.digest),
            1_700_000_000
        )
        .unwrap()
        .is_none());
        assert!(build_dm_relay_list_update(
            &kp.private_key_hex,
            &relays,
            false,
            None,
            1_700_000_000
        )
        .unwrap()
        .is_none());
    }
}
