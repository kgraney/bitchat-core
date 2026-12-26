//! Sans-I/O Nostr relay reliability state machines shared across `bitchat-ios` and `bitchat-android`:
//! - Tor stream-isolation contexts & `RelayPoolKey`
//! - Jittered reconnect backoff, permanent-disconnect error classification, background dead-relay
//!   floor, and Tor failure-wave / stalled-restart cooldown recovery
//! - NIP-01 `OK` publish confirmation tracker (`PublishConfirmationTracker`)
//! - NIP-01 `EOSE` completion & grace-timer tracker (`RelayEoseTracker` / `RelayEoseRegistry`)
//! - Bounded pending outbound event queue with TTL expiry & in-flight write rescue (`PendingEventQueue`)
//! - Bounded pending gift-wrap log tracker (`PendingGiftWrapTracker`)

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use crate::event::{EventKind, NostrEvent};
use crate::policy::{relay_reconnect_backoff_ms, RELAY_INITIAL_BACKOFF_MS, RELAY_MAX_BACKOFF_MS};
use crate::relay_admission::NostrFilter;

pub const RELAY_DEFAULT_BACKOFF_MULTIPLIER: f64 = 2.0;
pub const RELAY_DEFAULT_JITTER_RATIO: f64 = 0.2;
pub const RELAY_DEFAULT_FAILURE_COOLDOWN_MS: u64 = 600_000;
pub const RELAY_STABLE_CONNECTION_RESET_MS: u64 = 30_000;
pub const RELAY_BACKGROUND_DEAD_BACKOFF_MS: u64 = 900_000;
pub const RELAY_BACKGROUND_DEAD_MIN_ATTEMPTS: u32 = 4;
pub const RELAY_STALLED_TOR_RESTART_COOLDOWN_MS: u64 = 120_000;
pub const RELAY_STALLED_TOR_RESTART_MAX_COOLDOWN_MS: u64 = 1_800_000;
pub const RELAY_STALLED_TOR_FAILED_WAVE_THRESHOLD: u32 = 2;

pub const DEFAULT_PUBLISH_CONFIRMATION_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_EOSE_FALLBACK_MS: u64 = 10_000;
pub const DEFAULT_EOSE_GRACE_MS: u64 = 2_000;
pub const DEFAULT_PENDING_SEND_TTL_MS: u64 = 600_000;
pub const DEFAULT_PENDING_SEND_MAX_RETRIES: u32 = 3;
pub const MAX_ISOLATION_GEOHASH_TOKEN_BYTES: usize = 64;

// ---------------------------------------------------------------------------
// 1. Tor Stream-Isolation Contexts & RelayPoolKey
// ---------------------------------------------------------------------------

/// Normalizes a geohash / bridge isolation token: trim whitespace, lowercase, and truncate to
/// at most `MAX_ISOLATION_GEOHASH_TOKEN_BYTES` (64) UTF-8 bytes on a valid char boundary.
pub fn normalize_isolation_geohash_token(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.len() <= MAX_ISOLATION_GEOHASH_TOKEN_BYTES {
        return lower;
    }
    let mut end = 0usize;
    for ch in lower.chars() {
        let next = end + ch.len_utf8();
        if next > MAX_ISOLATION_GEOHASH_TOKEN_BYTES {
            break;
        }
        end = next;
    }
    lower[..end].to_string()
}

/// Tor stream-isolation context preventing cross-identity circuit correlation across DM,
/// public feed, geohash/bridge, and courier relay sockets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RelayIsolationContext {
    NostrDm,
    NostrFeed,
    NostrGeo(String),
    NostrCourier,
    NostrLegacy,
}

impl RelayIsolationContext {
    pub fn nostr_geo(token: &str) -> Self {
        Self::NostrGeo(normalize_isolation_geohash_token(token))
    }

    pub fn raw_value(&self) -> String {
        match self {
            Self::NostrDm => "nostr-dm".to_string(),
            Self::NostrFeed => "nostr-feed".to_string(),
            Self::NostrGeo(tok) => {
                let norm = normalize_isolation_geohash_token(tok);
                if norm.is_empty() {
                    "nostr-geo".to_string()
                } else {
                    format!("nostr-geo:{norm}")
                }
            }
            Self::NostrCourier => "nostr-courier".to_string(),
            Self::NostrLegacy => "nostr".to_string(),
        }
    }

    pub fn is_dynamic_geohash(&self) -> bool {
        matches!(self, Self::NostrGeo(_))
    }
}

/// Composite socket-pool identifier `(relay_url, isolation_context)` so the same relay URL
/// uses separate Tor circuits for DM, feed, geohash, and courier traffic.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RelayPoolKey {
    pub url: String,
    pub context: RelayIsolationContext,
}

impl RelayPoolKey {
    pub fn new(url: String, context: RelayIsolationContext) -> Self {
        let normalized_context = match context {
            RelayIsolationContext::NostrGeo(tok) => {
                RelayIsolationContext::NostrGeo(normalize_isolation_geohash_token(&tok))
            }
            other => other,
        };
        Self {
            url,
            context: normalized_context,
        }
    }

    /// Canonical pipeline key: bare `url` for `NostrDm`, `"<context>|<url>"` for all other contexts.
    pub fn pipeline_key(&self) -> String {
        match self.context {
            RelayIsolationContext::NostrDm => self.url.clone(),
            _ => format!("{}|{}", self.context.raw_value(), self.url),
        }
    }

    pub fn is_standing_default_pool(&self, default_relays: &[String]) -> bool {
        self.context == RelayIsolationContext::NostrDm
            && default_relays.iter().any(|r| r == &self.url)
    }
}

fn first_non_empty_tag_ci(tags: &[Vec<String>], target_lower: &str) -> Option<String> {
    for tag in tags {
        if tag.len() >= 2 && tag[0].eq_ignore_ascii_case(target_lower) {
            let trimmed = tag[1].trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Resolves the Tor stream-isolation context for an outbound Nostr event:
/// `explicit` > `kind 1401 (CourierDrop)` -> `NostrCourier` > first `g`/`G` tag -> `NostrGeo(val)`
/// > first `r`/`R` tag -> `NostrGeo("bridge-<val>")` > `NostrDm`.
pub fn resolve_event_isolation_context(
    event: &NostrEvent,
    explicit: Option<RelayIsolationContext>,
) -> RelayIsolationContext {
    if let Some(ctx) = explicit {
        return match ctx {
            RelayIsolationContext::NostrGeo(tok) => RelayIsolationContext::nostr_geo(&tok),
            other => other,
        };
    }
    if event.kind == EventKind::CourierDrop.as_u32() {
        return RelayIsolationContext::NostrCourier;
    }
    if let Some(g) = first_non_empty_tag_ci(&event.tags, "g") {
        return RelayIsolationContext::nostr_geo(&g);
    }
    if let Some(r) = first_non_empty_tag_ci(&event.tags, "r") {
        return RelayIsolationContext::nostr_geo(&format!("bridge-{r}"));
    }
    RelayIsolationContext::NostrDm
}

/// Resolves the Tor stream-isolation context for a NIP-01 subscription filter.
pub fn resolve_filter_isolation_context(
    filter: &NostrFilter,
    explicit: Option<RelayIsolationContext>,
) -> RelayIsolationContext {
    if let Some(ctx) = explicit {
        return match ctx {
            RelayIsolationContext::NostrGeo(tok) => RelayIsolationContext::nostr_geo(&tok),
            other => other,
        };
    }
    if let Some(ref kinds) = filter.kinds {
        if kinds.contains(&EventKind::CourierDrop.as_u32()) {
            return RelayIsolationContext::NostrCourier;
        }
    }

    let has_authors = filter.authors.as_ref().is_some_and(|a| !a.is_empty());
    let is_dm_or_meta_only = filter.kinds.as_ref().is_some_and(|k| {
        k.len() == 1
            && (k[0] == EventKind::GiftWrap.as_u32() || k[0] == EventKind::Metadata.as_u32())
    });

    if !has_authors && !is_dm_or_meta_only {
        if let Some(g_val) = filter
            .tag_filters
            .iter()
            .find(|(k, _)| k.trim_start_matches('#').eq_ignore_ascii_case("g"))
            .and_then(|(_, vals)| vals.iter().find(|v| !v.trim().is_empty()))
        {
            return RelayIsolationContext::nostr_geo(g_val);
        }
        if let Some(r_val) = filter
            .tag_filters
            .iter()
            .find(|(k, _)| k.trim_start_matches('#').eq_ignore_ascii_case("r"))
            .and_then(|(_, vals)| vals.iter().find(|v| !v.trim().is_empty()))
        {
            return RelayIsolationContext::nostr_geo(&format!("bridge-{}", r_val.trim()));
        }
    }

    if has_authors {
        if let Some(ref kinds) = filter.kinds {
            if kinds.len() == 1
                && (kinds[0] == EventKind::TextNote.as_u32()
                    || kinds[0] == EventKind::Metadata.as_u32())
            {
                return RelayIsolationContext::NostrFeed;
            }
        }
    }

    RelayIsolationContext::NostrDm
}

/// Filters candidate relay URLs by Tor `.onion` capability and optional default-relay allowlist.
pub fn filter_allowed_relays(
    urls: &[String],
    default_relays: &[String],
    allow_default_relays: bool,
    should_use_tor: bool,
) -> Vec<String> {
    let default_norm: HashSet<String> = default_relays
        .iter()
        .map(|d| d.trim().trim_end_matches('/').to_ascii_lowercase())
        .collect();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in urls {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_onion = if let Ok(parsed) = url::Url::parse(trimmed) {
            parsed.host_str().is_some_and(|h| {
                let stripped = h.trim_end_matches('.').to_ascii_lowercase();
                stripped == "onion" || stripped.ends_with(".onion")
            })
        } else {
            let lower = trimmed.to_ascii_lowercase();
            lower.contains(".onion:")
                || lower.ends_with(".onion")
                || lower.ends_with(".onion.")
                || lower.contains(".onion/")
                || lower.contains(".onion./")
        };
        if is_onion && !should_use_tor {
            continue;
        }
        let norm_key = trimmed.trim_end_matches('/').to_ascii_lowercase();
        if !allow_default_relays && default_norm.contains(&norm_key) {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 2. Jittered Reconnect Backoff, Error Classification & Tor Stall Recovery
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayDisconnectErrorKind {
    HostNotFound,
    BadServerResponse,
    Transient,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RelayBackoffPolicy {
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub backoff_multiplier: f64,
    pub max_reconnect_attempts: u32,
    pub jitter_ratio: f64,
    pub failure_cooldown_ms: u64,
}

impl Default for RelayBackoffPolicy {
    fn default() -> Self {
        Self {
            initial_backoff_ms: RELAY_INITIAL_BACKOFF_MS,
            max_backoff_ms: RELAY_MAX_BACKOFF_MS,
            backoff_multiplier: RELAY_DEFAULT_BACKOFF_MULTIPLIER,
            max_reconnect_attempts: 10,
            jitter_ratio: RELAY_DEFAULT_JITTER_RATIO,
            failure_cooldown_ms: RELAY_DEFAULT_FAILURE_COOLDOWN_MS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RelayBackoffInterval {
    pub base_ms: f64,
    pub jittered_ms: f64,
}

impl RelayBackoffPolicy {
    /// Computes deterministic `(base_ms, jittered_ms)` for 1-based `attempt` given caller-supplied
    /// `jitter_unit` in `[0.0, 1.0]` (clamped safely if out of range or non-finite).
    pub fn backoff_interval(&self, attempt: i32, jitter_unit: f64) -> RelayBackoffInterval {
        let init = self.initial_backoff_ms.max(1) as f64;
        let max = self.max_backoff_ms.max(self.initial_backoff_ms.max(1)) as f64;
        let mult = if self.backoff_multiplier.is_finite() && self.backoff_multiplier >= 1.0 {
            self.backoff_multiplier
        } else {
            1.0
        };
        let ratio = if self.jitter_ratio.is_finite() {
            self.jitter_ratio.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let unit = if jitter_unit.is_finite() {
            jitter_unit.clamp(0.0, 1.0)
        } else {
            0.5
        };

        let exp = attempt.saturating_sub(1).clamp(0, 30);
        let mut factor_pow = 1.0_f64;
        let mut i = 0;
        while i < exp {
            factor_pow *= mult;
            if factor_pow >= max / init {
                factor_pow = max / init;
                break;
            }
            i += 1;
        }
        let base_ms = (init * factor_pow).clamp(init, max);
        let jitter_factor = 1.0 + (unit * 2.0 - 1.0) * ratio;
        let jittered_ms = (base_ms * jitter_factor).max(0.0);
        RelayBackoffInterval {
            base_ms,
            jittered_ms,
        }
    }

    /// Over Tor, `BadServerResponse` (exit-node 403/429/502) retries with backoff rather than
    /// permanently failing the relay; DNS `HostNotFound` is always permanent until cooldown expires.
    pub const fn is_permanent_disconnect_error(
        &self,
        kind: RelayDisconnectErrorKind,
        via_tor: bool,
    ) -> bool {
        match kind {
            RelayDisconnectErrorKind::HostNotFound => true,
            RelayDisconnectErrorKind::BadServerResponse => !via_tor,
            RelayDisconnectErrorKind::Transient => false,
        }
    }

    /// True iff the relay is currently marked permanently failed (auto-decays to `false` once
    /// `now_ms - last_disconnected_at_ms >= failure_cooldown_ms`).
    pub const fn is_permanently_failed(
        &self,
        reconnect_attempts: u32,
        last_error: Option<RelayDisconnectErrorKind>,
        last_disconnected_at_ms: Option<u64>,
        now_ms: u64,
        via_tor: bool,
    ) -> bool {
        if let Some(disc_ms) = last_disconnected_at_ms {
            if now_ms < disc_ms || now_ms.saturating_sub(disc_ms) >= self.failure_cooldown_ms {
                return false;
            }
        }
        if reconnect_attempts >= self.max_reconnect_attempts {
            return true;
        }
        match last_error {
            Some(kind) => self.is_permanent_disconnect_error(kind, via_tor),
            None => false,
        }
    }
}

/// Computes effective reconnect delay honoring Android's background dead-relay clamp (`>= 15m`
/// when backgrounded, `attempt >= 4`, and another healthy alternative relay exists) and
/// quarantine cooldown floor.
pub fn effective_reconnect_delay_ms(
    attempt: i32,
    quarantine_cooldown_ms: u64,
    is_background: bool,
    has_healthy_alternative: bool,
) -> u64 {
    let mut delay = relay_reconnect_backoff_ms(attempt);
    if is_background
        && has_healthy_alternative
        && attempt >= (RELAY_BACKGROUND_DEAD_MIN_ATTEMPTS as i32)
    {
        delay = delay.max(RELAY_BACKGROUND_DEAD_BACKOFF_MS);
    }
    delay.max(quarantine_cooldown_ms)
}

/// Exponential cooldown after `consecutive_restarts` stalled-Tor restarts:
/// `min(120_000 * 2^min(saturating_sub(restarts, 1), 16), 1_800_000)`.
pub const fn stalled_tor_restart_cooldown_ms(consecutive_restarts: u32) -> u64 {
    let shift = consecutive_restarts.saturating_sub(1);
    let clamped_shift = if shift > 16 { 16 } else { shift };
    let scaled = RELAY_STALLED_TOR_RESTART_COOLDOWN_MS.saturating_mul(1u64 << clamped_shift);
    if scaled > RELAY_STALLED_TOR_RESTART_MAX_COOLDOWN_MS {
        RELAY_STALLED_TOR_RESTART_MAX_COOLDOWN_MS
    } else {
        scaled
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorWaveDecision {
    None,
    RotateCircuit,
    RotateCircuitAndRestartTor,
}

/// Tracks standing DM relay failure waves over Tor to coordinate circuit rotation and
/// cooldown-gated Arti restarts.
#[derive(Debug, Clone, Default)]
pub struct TorFailureWaveTracker {
    failed_pools_in_wave: HashSet<String>,
    failed_wave_count: u32,
    last_stalled_restart_ms: Option<u64>,
    consecutive_stalled_restarts: u32,
}

impl TorFailureWaveTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn consecutive_stalled_restarts(&self) -> u32 {
        self.consecutive_stalled_restarts
    }

    pub fn failed_wave_count(&self) -> u32 {
        self.failed_wave_count
    }

    /// Resets wave & stalled-restart counters when any standing DM pool connects cleanly.
    pub fn on_dm_pool_connected(&mut self) {
        self.failed_pools_in_wave.clear();
        self.failed_wave_count = 0;
        self.consecutive_stalled_restarts = 0;
    }

    /// Records a standing DM pool failure over Tor and returns whether to rotate circuit
    /// and/or restart Tor.
    pub fn on_standing_dm_pool_failed(
        &mut self,
        pool_key: &str,
        eligible_standing_count: usize,
        tor_ready: bool,
        tor_foreground: bool,
        now_ms: u64,
    ) -> TorWaveDecision {
        if eligible_standing_count == 0 {
            return TorWaveDecision::None;
        }
        self.failed_pools_in_wave.insert(pool_key.to_string());
        if self.failed_pools_in_wave.len() < eligible_standing_count {
            return TorWaveDecision::None;
        }
        self.failed_pools_in_wave.clear();
        self.failed_wave_count = self.failed_wave_count.saturating_add(1);

        if tor_ready
            && tor_foreground
            && self.failed_wave_count >= RELAY_STALLED_TOR_FAILED_WAVE_THRESHOLD
        {
            let cooldown = stalled_tor_restart_cooldown_ms(self.consecutive_stalled_restarts);
            let cooldown_elapsed = self
                .last_stalled_restart_ms
                .is_none_or(|last| now_ms < last || now_ms.saturating_sub(last) >= cooldown);
            if cooldown_elapsed {
                self.failed_wave_count = 0;
                self.last_stalled_restart_ms = Some(now_ms);
                self.consecutive_stalled_restarts =
                    self.consecutive_stalled_restarts.saturating_add(1);
                return TorWaveDecision::RotateCircuitAndRestartTor;
            }
        }
        TorWaveDecision::RotateCircuit
    }

    /// Clears transient wave progress (e.g. on user-triggered recovery) while preserving restart backoff.
    pub fn reset_for_recovery(&mut self) {
        self.failed_pools_in_wave.clear();
        self.failed_wave_count = 0;
    }

    /// Clears all state (e.g. on panic wipe).
    pub fn clear_all(&mut self) {
        self.failed_pools_in_wave.clear();
        self.failed_wave_count = 0;
        self.last_stalled_restart_ms = None;
        self.consecutive_stalled_restarts = 0;
    }
}

// ---------------------------------------------------------------------------
// 3. NIP-01 `OK` Publish Confirmation Tracker
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishExpectResult {
    pub token: u64,
    pub superseded_token: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishResolution {
    pub event_id: String,
    pub token: u64,
    pub accepted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishConnectFlush {
    pub event_id: String,
    pub token: u64,
    pub already_confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishTimeoutResult {
    pub event_id: String,
    pub token: u64,
    pub awaiting_relays: Vec<String>,
}

#[derive(Debug, Clone)]
struct ConfirmedEntry {
    token: u64,
    already_confirmed: bool,
    awaiting_relays: HashSet<String>,
    awaiting_connect: HashSet<String>,
    pending_ok_count_by_relay: HashMap<String, u32>,
    pending_write_tokens_by_relay: HashMap<String, HashSet<u64>>,
}

/// Sans-I/O NIP-01 `OK` confirmation tracker unifying Android `NostrPublishConfirmations` and
/// iOS `ConfirmedSendState` (supersession safety, connecting-relay rescue, post-OK best-effort
/// fan-out, and token-fenced timeouts).
#[derive(Debug, Clone)]
pub struct PublishConfirmationTracker {
    next_token: u64,
    pending: HashMap<String, ConfirmedEntry>,
}

impl Default for PublishConfirmationTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl PublishConfirmationTracker {
    pub fn new() -> Self {
        Self {
            next_token: 1,
            pending: HashMap::new(),
        }
    }

    /// Registers an outbound publish awaiting NIP-01 `OK` across `connected_relays` (sent now)
    /// and `connecting_relays` (mid-handshake; will flush on `on_relay_connected`).
    ///
    /// Returns `None` if both relay lists contain zero non-blank entries.
    pub fn expect(
        &mut self,
        event_id: &str,
        connected_relays: &[String],
        connecting_relays: &[String],
    ) -> Option<PublishExpectResult> {
        let mut connected: HashSet<String> = HashSet::new();
        for r in connected_relays {
            let trimmed = r.trim();
            if !trimmed.is_empty() {
                connected.insert(trimmed.to_string());
            }
        }
        let mut connecting: HashSet<String> = HashSet::new();
        for r in connecting_relays {
            let trimmed = r.trim();
            if !trimmed.is_empty() && !connected.contains(trimmed) {
                connecting.insert(trimmed.to_string());
            }
        }
        if connected.is_empty() && connecting.is_empty() {
            return None;
        }

        let token = self.next_token;
        self.next_token = self.next_token.wrapping_add(1).max(1);

        let previous = self.pending.remove(event_id);
        let superseded_token = previous
            .as_ref()
            .filter(|p| !p.already_confirmed)
            .map(|p| p.token);

        let mut pending_ok_count_by_relay = HashMap::new();
        let mut pending_write_tokens_by_relay: HashMap<String, HashSet<u64>> = HashMap::new();

        if let Some(prev) = previous {
            for (relay, count) in prev.pending_ok_count_by_relay {
                if count > 0 {
                    pending_ok_count_by_relay.insert(relay, count);
                }
            }
            for (relay, tokens) in prev.pending_write_tokens_by_relay {
                if !tokens.is_empty() {
                    pending_write_tokens_by_relay.insert(relay, tokens);
                }
            }
        }

        for relay in &connected {
            *pending_ok_count_by_relay.entry(relay.clone()).or_insert(0) += 1;
            pending_write_tokens_by_relay
                .entry(relay.clone())
                .or_default()
                .insert(token);
        }

        // Preserve any relays only tracked as awaiting_connect.
        connected.retain(|r| !r.is_empty());
        self.pending.insert(
            event_id.to_string(),
            ConfirmedEntry {
                token,
                already_confirmed: false,
                awaiting_relays: connected,
                awaiting_connect: connecting,
                pending_ok_count_by_relay,
                pending_write_tokens_by_relay,
            },
        );
        Some(PublishExpectResult {
            token,
            superseded_token,
        })
    }

    /// Called when `relay_key` finishes connecting. Moves it from `awaiting_connect` into
    /// `awaiting_relays` (for unconfirmed entries) and returns events that should now be written.
    pub fn on_relay_connected(&mut self, relay_key: &str) -> Vec<PublishConnectFlush> {
        let mut flushes = Vec::new();
        let mut to_remove = Vec::new();

        for (event_id, entry) in &mut self.pending {
            if !entry.awaiting_connect.remove(relay_key) {
                continue;
            }
            flushes.push(PublishConnectFlush {
                event_id: event_id.clone(),
                token: entry.token,
                already_confirmed: entry.already_confirmed,
            });
            if entry.already_confirmed {
                if entry.awaiting_connect.is_empty() {
                    to_remove.push(event_id.clone());
                }
            } else {
                entry.awaiting_relays.insert(relay_key.to_string());
                *entry
                    .pending_ok_count_by_relay
                    .entry(relay_key.to_string())
                    .or_insert(0) += 1;
                entry
                    .pending_write_tokens_by_relay
                    .entry(relay_key.to_string())
                    .or_default()
                    .insert(entry.token);
            }
        }
        for id in to_remove {
            self.pending.remove(&id);
        }
        bitchat_wire::compact_sort_unstable_by(&mut flushes, |a, b| a.event_id.cmp(&b.event_id));
        flushes
    }

    /// Called when an async socket write for `(event_id, relay_key, token)` completes.
    /// Releases the write token; if `!succeeded`, releases one pending ACK slot on that relay.
    pub fn on_write_finished(
        &mut self,
        event_id: &str,
        relay_key: &str,
        token: u64,
        succeeded: bool,
    ) -> Option<PublishResolution> {
        let had_token = {
            let entry = self.pending.get_mut(event_id)?;
            if let Some(tokens) = entry.pending_write_tokens_by_relay.get_mut(relay_key) {
                let removed = tokens.remove(&token);
                if tokens.is_empty() {
                    entry.pending_write_tokens_by_relay.remove(relay_key);
                }
                removed
            } else {
                false
            }
        };

        if succeeded || !had_token {
            return None;
        }
        self.on_answer(event_id, relay_key, false, true)
    }

    /// Processes a NIP-01 `OK` response (or socket disconnect when `socket_connected == false`).
    pub fn on_answer(
        &mut self,
        event_id: &str,
        relay_key: &str,
        accepted: bool,
        socket_connected: bool,
    ) -> Option<PublishResolution> {
        let entry = self.pending.get_mut(event_id)?;

        if accepted {
            let tracked = entry.awaiting_relays.contains(relay_key)
                || entry.awaiting_connect.contains(relay_key)
                || entry
                    .pending_ok_count_by_relay
                    .get(relay_key)
                    .copied()
                    .unwrap_or(0)
                    > 0;
            if !tracked {
                return None;
            }
            let was_confirmed = entry.already_confirmed;
            let token = entry.token;
            entry.already_confirmed = true;
            entry.awaiting_relays.clear();
            entry.pending_ok_count_by_relay.clear();
            entry.pending_write_tokens_by_relay.clear();
            entry.awaiting_connect.remove(relay_key);
            if entry.awaiting_connect.is_empty() {
                self.pending.remove(event_id);
            }
            return if was_confirmed {
                None
            } else {
                Some(PublishResolution {
                    event_id: event_id.to_string(),
                    token,
                    accepted: true,
                })
            };
        }

        // Negative answer or disconnect.
        let in_awaiting = entry.awaiting_relays.contains(relay_key);
        let in_connect = entry.awaiting_connect.contains(relay_key);
        let pending_count = entry
            .pending_ok_count_by_relay
            .get(relay_key)
            .copied()
            .unwrap_or(0);
        if !in_awaiting && !in_connect && pending_count == 0 {
            return None;
        }

        if socket_connected && pending_count > 1 {
            // Supersession protection: a stale OK=false from an earlier attempt on the same
            // connected socket only decrements the counter without failing the active attempt.
            entry
                .pending_ok_count_by_relay
                .insert(relay_key.to_string(), pending_count - 1);
            return None;
        }

        entry.awaiting_relays.remove(relay_key);
        entry.awaiting_connect.remove(relay_key);
        entry.pending_ok_count_by_relay.remove(relay_key);
        entry.pending_write_tokens_by_relay.remove(relay_key);

        if entry.awaiting_relays.is_empty() && entry.awaiting_connect.is_empty() {
            let removed = self.pending.remove(event_id)?;
            if removed.already_confirmed {
                None
            } else {
                Some(PublishResolution {
                    event_id: event_id.to_string(),
                    token: removed.token,
                    accepted: false,
                })
            }
        } else {
            None
        }
    }

    /// Drops `relay_key` from every pending publish (treating the socket as disconnected) and
    /// returns all newly-failed publish resolutions.
    pub fn on_relay_gone(&mut self, relay_key: &str) -> Vec<PublishResolution> {
        let mut ids: Vec<String> = self.pending.keys().cloned().collect();
        bitchat_wire::compact_sort_unstable_by(&mut ids, String::cmp);
        let mut resolutions = Vec::new();
        for id in ids {
            if let Some(res) = self.on_answer(&id, relay_key, false, false) {
                resolutions.push(res);
            }
        }
        resolutions
    }

    /// Times out `event_id` (optionally fenced to `expected_token` so stale timers are ignored).
    pub fn on_timeout(
        &mut self,
        event_id: &str,
        expected_token: Option<u64>,
    ) -> Option<PublishTimeoutResult> {
        let entry = self.pending.get(event_id)?;
        if let Some(tok) = expected_token {
            if entry.token != tok {
                return None;
            }
        }
        let removed = self.pending.remove(event_id)?;
        if removed.already_confirmed {
            return None;
        }
        let mut awaiting_relays: Vec<String> = removed.awaiting_relays.into_iter().collect();
        bitchat_wire::compact_sort_unstable_by(&mut awaiting_relays, String::cmp);
        Some(PublishTimeoutResult {
            event_id: event_id.to_string(),
            token: removed.token,
            awaiting_relays,
        })
    }

    /// Fails all unconfirmed pending publishes and clears the tracker (idempotent).
    pub fn fail_all(&mut self) -> Vec<PublishResolution> {
        let drained = std::mem::take(&mut self.pending);
        let mut out: Vec<PublishResolution> = drained
            .into_iter()
            .filter_map(|(event_id, entry)| {
                if entry.already_confirmed {
                    None
                } else {
                    Some(PublishResolution {
                        event_id,
                        token: entry.token,
                        accepted: false,
                    })
                }
            })
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut out, |a, b| a.event_id.cmp(&b.event_id));
        out
    }

    pub fn has_pending_for(&self, relay_key: &str) -> bool {
        self.pending.values().any(|e| {
            e.awaiting_relays.contains(relay_key)
                || e.awaiting_connect.contains(relay_key)
                || e.pending_ok_count_by_relay
                    .get(relay_key)
                    .copied()
                    .unwrap_or(0)
                    > 0
        })
    }

    pub fn clear(&mut self) {
        self.pending.clear();
    }
}

// ---------------------------------------------------------------------------
// 4. NIP-01 EOSE Completion & Grace Tracker
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEoseTracker {
    pub awaiting_send: BTreeSet<String>,
    pub awaiting_eose: BTreeSet<String>,
    pub did_send: bool,
    pub received_eose: bool,
    pub grace_scheduled: bool,
    pub allows_grace: bool,
    pub keeps_targets_until_first_send: bool,
    pub has_sent_req: bool,
    pub epoch: u64,
}

impl RelayEoseTracker {
    pub fn new(
        relay_keys: &[String],
        epoch: u64,
        allows_grace: bool,
        keeps_targets_until_first_send: bool,
    ) -> Self {
        let mut awaiting_send: BTreeSet<String> = BTreeSet::new();
        for r in relay_keys {
            let trimmed = r.trim();
            if !trimmed.is_empty() {
                awaiting_send.insert(trimmed.to_string());
            }
        }
        Self {
            awaiting_send,
            awaiting_eose: BTreeSet::new(),
            did_send: false,
            received_eose: false,
            grace_scheduled: false,
            allows_grace,
            keeps_targets_until_first_send,
            has_sent_req: false,
            epoch,
        }
    }

    pub fn is_complete(&self) -> bool {
        (self.did_send && self.awaiting_eose.is_empty())
            || (self.awaiting_send.is_empty() && self.awaiting_eose.is_empty())
    }

    pub fn tracks(&self, relay_key: &str) -> bool {
        self.awaiting_send.contains(relay_key) || self.awaiting_eose.contains(relay_key)
    }

    fn holds_targets(&self) -> bool {
        self.keeps_targets_until_first_send && !self.has_sent_req
    }

    fn await_send_again(&mut self, relay_key: &str) {
        if self.awaiting_eose.remove(relay_key) {
            self.awaiting_send.insert(relay_key.to_string());
        }
        self.did_send = !self.awaiting_eose.is_empty() || self.received_eose;
    }

    /// Moves `relay_key` from `awaiting_send` to `awaiting_eose` and sets `did_send = true`.
    pub fn mark_subscribed(&mut self, relay_key: &str) -> bool {
        if self.awaiting_send.remove(relay_key) {
            self.awaiting_eose.insert(relay_key.to_string());
            self.did_send = true;
            true
        } else {
            false
        }
    }

    pub fn mark_req_write_succeeded(&mut self) {
        self.has_sent_req = true;
    }

    /// Records an inbound `EOSE` from `relay_key`. Ignores untracked relays.
    pub fn record_eose(&mut self, relay_key: &str) -> bool {
        let removed_send = self.awaiting_send.remove(relay_key);
        let removed_eose = self.awaiting_eose.remove(relay_key);
        if !removed_send && !removed_eose {
            return false;
        }
        self.did_send = true;
        self.received_eose = true;
        self.has_sent_req = true;
        true
    }

    /// Returns `true` at most once when the caller should schedule the short EOSE grace timer
    /// (typically 2 s after first EOSE while slower relays remain).
    pub fn consume_grace_schedule(&mut self) -> bool {
        if self.allows_grace && self.received_eose && !self.is_complete() && !self.grace_scheduled {
            self.grace_scheduled = true;
            true
        } else {
            false
        }
    }

    /// Handles a failed `REQ` write on `relay_key`.
    pub fn mark_send_failed(&mut self, relay_key: &str) {
        if self.holds_targets() {
            self.await_send_again(relay_key);
            return;
        }
        self.awaiting_send.remove(relay_key);
        self.awaiting_eose.remove(relay_key);
        if self.awaiting_eose.is_empty() && !self.received_eose {
            self.did_send = false;
        }
    }

    /// Handles a relay disconnection / removal for `relay_key`.
    pub fn drop_relay(&mut self, relay_key: &str) {
        if self.holds_targets() {
            self.await_send_again(relay_key);
            return;
        }
        self.awaiting_send.remove(relay_key);
        self.awaiting_eose.remove(relay_key);
    }
}

/// Multi-subscription EOSE tracker registry keyed by `subscription_id`.
#[derive(Debug, Clone, Default)]
pub struct RelayEoseRegistry {
    trackers: HashMap<String, RelayEoseTracker>,
}

impl RelayEoseRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &mut self,
        subscription_id: String,
        relay_keys: &[String],
        epoch: u64,
        allows_grace: bool,
        keeps_targets_until_first_send: bool,
    ) -> RelayEoseTracker {
        let tracker = RelayEoseTracker::new(
            relay_keys,
            epoch,
            allows_grace,
            keeps_targets_until_first_send,
        );
        self.trackers.insert(subscription_id, tracker.clone());
        tracker
    }

    pub fn get(&self, subscription_id: &str) -> Option<RelayEoseTracker> {
        self.trackers.get(subscription_id).cloned()
    }

    pub fn remove(&mut self, subscription_id: &str) -> Option<RelayEoseTracker> {
        self.trackers.remove(subscription_id)
    }

    pub fn mark_subscribed(&mut self, subscription_id: &str, relay_key: &str) -> bool {
        self.trackers
            .get_mut(subscription_id)
            .is_some_and(|t| t.mark_subscribed(relay_key))
    }

    pub fn mark_req_write_succeeded(&mut self, subscription_id: &str) {
        if let Some(t) = self.trackers.get_mut(subscription_id) {
            t.mark_req_write_succeeded();
        }
    }

    pub fn record_eose(
        &mut self,
        subscription_id: &str,
        relay_key: &str,
    ) -> Option<RelayEoseTracker> {
        let t = self.trackers.get_mut(subscription_id)?;
        if !t.record_eose(relay_key) {
            return None;
        }
        Some(t.clone())
    }

    pub fn consume_grace_schedule(&mut self, subscription_id: &str) -> bool {
        self.trackers
            .get_mut(subscription_id)
            .is_some_and(|t| t.consume_grace_schedule())
    }

    pub fn mark_send_failed(
        &mut self,
        subscription_id: &str,
        relay_key: &str,
    ) -> Option<RelayEoseTracker> {
        let t = self.trackers.get_mut(subscription_id)?;
        t.mark_send_failed(relay_key);
        Some(t.clone())
    }

    /// Drops `relay_key` across all tracked subscriptions and returns IDs that became complete.
    pub fn drop_relay(&mut self, relay_key: &str) -> Vec<String> {
        let mut completed = Vec::new();
        for (sub_id, tracker) in &mut self.trackers {
            if tracker.tracks(relay_key) {
                tracker.drop_relay(relay_key);
                if tracker.is_complete() {
                    completed.push(sub_id.clone());
                }
            }
        }
        bitchat_wire::compact_sort_unstable_by(&mut completed, String::cmp);
        completed
    }

    pub fn clear(&mut self) {
        self.trackers.clear();
    }
}

// ---------------------------------------------------------------------------
// 5. Pending Outbound Event Queue & In-Flight Write Rescue
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEventDelivery {
    pub queue_id: u64,
    pub event: NostrEvent,
    pub encoded_message: Option<String>,
    pub live_location_token: Option<i64>,
    pub requires_location_authorization: bool,
    pub owner: Option<String>,
    pub enqueued_at_ms: u64,
    pub retry_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEnqueueResult {
    pub queue_id: Option<u64>,
    pub dropped_queue_ids: Vec<u64>,
    pub total_overflow_drops: u64,
}

#[derive(Debug, Clone)]
struct QueueEntry {
    queue_id: u64,
    event: NostrEvent,
    pending_relays: HashSet<String>,
    encoded_message: Option<String>,
    live_location_token: Option<i64>,
    requires_location_authorization: bool,
    owner: Option<String>,
    enqueued_at_ms: u64,
    expires_at_ms: Option<u64>,
    retry_count_by_relay: HashMap<String, u32>,
}

#[derive(Debug, Clone)]
struct InFlightWrite {
    write_token: u64,
    connection_id: u64,
    event: NostrEvent,
    encoded_message: String,
    requires_location_authorization: bool,
    enqueued_at_ms: u64,
    expires_at_ms: Option<u64>,
    retry_count: u32,
}

/// Thread-safe-ready Sans-I/O bounded FIFO outbound event queue unifying Android
/// `NostrPendingEventQueue` and iOS `messageQueue` + `inFlightFireAndForgetWrites`.
#[derive(Debug, Clone)]
pub struct PendingEventQueue {
    capacity: usize,
    max_retries: u32,
    next_queue_id: u64,
    next_write_token: u64,
    overflow_drop_count: u64,
    entries: VecDeque<QueueEntry>,
    in_flight: HashMap<(String, String), InFlightWrite>,
    /// Entries dropped by calls that cannot report them, handed out by the next one that can.
    unreported_drops: Vec<u64>,
}

impl PendingEventQueue {
    pub fn new(capacity: usize, max_retries: u32) -> Self {
        Self {
            capacity: capacity.max(1),
            max_retries,
            next_queue_id: 1,
            next_write_token: 1,
            overflow_drop_count: 0,
            entries: VecDeque::new(),
            in_flight: HashMap::new(),
            unreported_drops: Vec::new(),
        }
    }

    pub fn overflow_drop_count(&self) -> u64 {
        self.overflow_drop_count
    }

    /// Drops expired entries and returns every dropped ID the caller has not been told about.
    fn prune_expired(&mut self, now_ms: u64) -> Vec<u64> {
        let mut dropped = std::mem::take(&mut self.unreported_drops);
        self.entries.retain(|e| {
            let expired = e.expires_at_ms.is_some_and(|exp| exp <= now_ms);
            if expired {
                dropped.push(e.queue_id);
                false
            } else {
                true
            }
        });
        dropped
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &mut self,
        event: NostrEvent,
        relay_keys: &[String],
        encoded_message: Option<String>,
        live_location_token: Option<i64>,
        requires_location_authorization: bool,
        owner: Option<String>,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> PendingEnqueueResult {
        let mut pending_relays: HashSet<String> = HashSet::new();
        for r in relay_keys {
            let trimmed = r.trim();
            if !trimmed.is_empty() {
                pending_relays.insert(trimmed.to_string());
            }
        }
        if pending_relays.is_empty() {
            return PendingEnqueueResult {
                queue_id: None,
                dropped_queue_ids: Vec::new(),
                total_overflow_drops: self.overflow_drop_count,
            };
        }

        let mut dropped = self.prune_expired(now_ms);
        if expires_at_ms.is_some_and(|exp| exp <= now_ms) {
            return PendingEnqueueResult {
                queue_id: None,
                dropped_queue_ids: dropped,
                total_overflow_drops: self.overflow_drop_count,
            };
        }

        if self.entries.len() >= self.capacity {
            if let Some(evicted) = self.entries.pop_front() {
                dropped.push(evicted.queue_id);
                self.overflow_drop_count = self.overflow_drop_count.saturating_add(1);
            }
        }

        let queue_id = self.next_queue_id;
        self.next_queue_id = self.next_queue_id.wrapping_add(1).max(1);
        self.entries.push_back(QueueEntry {
            queue_id,
            event,
            pending_relays,
            encoded_message,
            live_location_token,
            requires_location_authorization,
            owner,
            enqueued_at_ms: now_ms,
            expires_at_ms,
            retry_count_by_relay: HashMap::new(),
        });
        PendingEnqueueResult {
            queue_id: Some(queue_id),
            dropped_queue_ids: dropped,
            total_overflow_drops: self.overflow_drop_count,
        }
    }

    pub fn pending_for_relay(
        &mut self,
        relay_key: &str,
        now_ms: u64,
    ) -> (Vec<PendingEventDelivery>, Vec<u64>) {
        let expired = self.prune_expired(now_ms);
        let deliveries = self
            .entries
            .iter()
            .filter(|e| e.pending_relays.contains(relay_key))
            .map(|e| PendingEventDelivery {
                queue_id: e.queue_id,
                event: e.event.clone(),
                encoded_message: e.encoded_message.clone(),
                live_location_token: e.live_location_token,
                requires_location_authorization: e.requires_location_authorization,
                owner: e.owner.clone(),
                enqueued_at_ms: e.enqueued_at_ms,
                retry_count: e.retry_count_by_relay.get(relay_key).copied().unwrap_or(0),
            })
            .collect();
        (deliveries, expired)
    }

    pub fn has_pending_for(&mut self, relay_key: &str, now_ms: u64) -> bool {
        self.unreported_drops = self.prune_expired(now_ms);
        self.entries
            .iter()
            .any(|e| e.pending_relays.contains(relay_key))
    }

    /// Marks `(queue_id, relay_key)` delivered. Returns `true` if the entire entry became empty and was removed.
    pub fn mark_delivered(&mut self, queue_id: u64, relay_key: &str) -> bool {
        let mut remove_idx = None;
        for (idx, entry) in self.entries.iter_mut().enumerate() {
            if entry.queue_id != queue_id {
                continue;
            }
            entry.pending_relays.remove(relay_key);
            entry.retry_count_by_relay.remove(relay_key);
            if entry.pending_relays.is_empty() {
                remove_idx = Some(idx);
            }
            break;
        }
        if let Some(idx) = remove_idx {
            self.entries.remove(idx);
            true
        } else {
            false
        }
    }

    pub fn remove(&mut self, queue_id: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.queue_id != queue_id);
        self.entries.len() != before
    }

    pub fn remove_by_owner(&mut self, owner: &str) -> Vec<u64> {
        let mut removed = Vec::new();
        self.entries.retain(|e| {
            if e.owner.as_deref() == Some(owner) {
                removed.push(e.queue_id);
                false
            } else {
                true
            }
        });
        removed
    }

    /// Removes `relay_key` from entries owned by any owner in `owners` (mapping `None` owner to `""`).
    /// Returns queue IDs of entries that became empty and were deleted.
    pub fn remove_relay_for_owners(&mut self, relay_key: &str, owners: &[String]) -> Vec<u64> {
        if owners.is_empty() {
            return Vec::new();
        }
        let owner_set: HashSet<&str> = owners.iter().map(String::as_str).collect();
        let mut removed = Vec::new();
        self.entries.retain_mut(|e| {
            let entry_owner = e.owner.as_deref().unwrap_or("");
            if owner_set.contains(entry_owner) {
                e.pending_relays.remove(relay_key);
                e.retry_count_by_relay.remove(relay_key);
                if e.pending_relays.is_empty() {
                    removed.push(e.queue_id);
                    return false;
                }
            }
            true
        });
        removed
    }

    pub fn remove_relay(&mut self, relay_key: &str) -> Vec<u64> {
        self.in_flight.retain(|(_, rk), _| rk != relay_key);
        let mut removed = Vec::new();
        self.entries.retain_mut(|e| {
            e.pending_relays.remove(relay_key);
            e.retry_count_by_relay.remove(relay_key);
            if e.pending_relays.is_empty() {
                removed.push(e.queue_id);
                false
            } else {
                true
            }
        });
        removed
    }

    /// Drops all entries tied to live location authorization (`live_location_token.is_some()` or
    /// `requires_location_authorization == true`), including any matching in-flight writes.
    pub fn remove_live_location_events(&mut self) -> Vec<u64> {
        self.in_flight
            .retain(|_, w| !w.requires_location_authorization);
        let mut removed = Vec::new();
        self.entries.retain(|e| {
            if e.live_location_token.is_some() || e.requires_location_authorization {
                removed.push(e.queue_id);
                false
            } else {
                true
            }
        });
        removed
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.in_flight.clear();
        self.unreported_drops.clear();
    }

    pub fn len(&mut self, now_ms: u64) -> usize {
        self.unreported_drops = self.prune_expired(now_ms);
        self.entries.len()
    }

    pub fn is_empty(&mut self, now_ms: u64) -> bool {
        self.len(now_ms) == 0
    }

    // --- In-flight fire-and-forget write rescue (iOS parity) ---

    #[allow(clippy::too_many_arguments)]
    pub fn record_in_flight_write(
        &mut self,
        event: NostrEvent,
        encoded_message: String,
        relay_key: &str,
        connection_id: u64,
        requires_location_authorization: bool,
        enqueued_at_ms: u64,
        expires_at_ms: Option<u64>,
        retry_count: u32,
    ) -> u64 {
        let token = self.next_write_token;
        self.next_write_token = self.next_write_token.wrapping_add(1).max(1);
        let key = (event.id.clone(), relay_key.to_string());
        self.in_flight.insert(
            key,
            InFlightWrite {
                write_token: token,
                connection_id,
                event,
                encoded_message,
                requires_location_authorization,
                enqueued_at_ms,
                expires_at_ms,
                retry_count,
            },
        );
        token
    }

    fn requeue_write(
        &mut self,
        relay_key: &str,
        write: InFlightWrite,
        pool_still_tracked: bool,
        location_authorized: bool,
        now_ms: u64,
    ) -> bool {
        if !pool_still_tracked {
            return false;
        }
        if write.requires_location_authorization && !location_authorized {
            return false;
        }
        if write.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
            return false;
        }
        let next_retry = write.retry_count.saturating_add(1);
        if next_retry > self.max_retries {
            return false;
        }

        // Prune expired entries BEFORE coalescing so a live rescued write never folds into an
        // already-expired entry and gets discarded on the next poll.
        self.unreported_drops = self.prune_expired(now_ms);

        // Coalesce into existing live queued entry with matching event.id if present.
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.event.id == write.event.id)
        {
            existing.pending_relays.insert(relay_key.to_string());
            existing.requires_location_authorization |= write.requires_location_authorization;
            existing.expires_at_ms = match (existing.expires_at_ms, write.expires_at_ms) {
                (None, _) | (_, None) => None,
                (Some(a), Some(b)) => Some(a.max(b)),
            };
            let prior = existing
                .retry_count_by_relay
                .get(relay_key)
                .copied()
                .unwrap_or(0);
            existing
                .retry_count_by_relay
                .insert(relay_key.to_string(), prior.max(next_retry));
            return true;
        }

        if self.entries.len() >= self.capacity {
            if let Some(evicted) = self.entries.pop_front() {
                self.unreported_drops.push(evicted.queue_id);
                self.overflow_drop_count = self.overflow_drop_count.saturating_add(1);
            }
        }
        let queue_id = self.next_queue_id;
        self.next_queue_id = self.next_queue_id.wrapping_add(1).max(1);
        let mut pending_relays = HashSet::new();
        pending_relays.insert(relay_key.to_string());
        let mut retry_count_by_relay = HashMap::new();
        retry_count_by_relay.insert(relay_key.to_string(), next_retry);
        self.entries.push_back(QueueEntry {
            queue_id,
            event: write.event,
            pending_relays,
            encoded_message: Some(write.encoded_message),
            live_location_token: None,
            requires_location_authorization: write.requires_location_authorization,
            owner: None,
            enqueued_at_ms: write.enqueued_at_ms,
            expires_at_ms: write.expires_at_ms,
            retry_count_by_relay,
        });
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_in_flight_write(
        &mut self,
        event_id: &str,
        relay_key: &str,
        write_token: u64,
        succeeded: bool,
        pool_still_tracked: bool,
        location_authorized: bool,
        now_ms: u64,
    ) -> bool {
        let key = (event_id.to_string(), relay_key.to_string());
        let matches = self
            .in_flight
            .get(&key)
            .is_some_and(|w| w.write_token == write_token);
        if !matches {
            return false;
        }
        let Some(write) = self.in_flight.remove(&key) else {
            return false;
        };
        if succeeded {
            return false;
        }
        self.requeue_write(
            relay_key,
            write,
            pool_still_tracked,
            location_authorized,
            now_ms,
        )
    }

    /// Rescues in-flight writes belonging to `(relay_key, connection_id)` on socket disconnect,
    /// sorted by `enqueued_at_ms` ascending.
    pub fn requeue_in_flight_for_connection(
        &mut self,
        relay_key: &str,
        connection_id: u64,
        pool_still_tracked: bool,
        location_authorized: bool,
        now_ms: u64,
    ) -> usize {
        let keys: Vec<(String, String)> = self
            .in_flight
            .iter()
            .filter(|((_, rk), w)| rk == relay_key && w.connection_id == connection_id)
            .map(|(k, _)| k.clone())
            .collect();
        let mut writes: Vec<InFlightWrite> = keys
            .into_iter()
            .filter_map(|k| self.in_flight.remove(&k))
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut writes, |a, b| {
            a.enqueued_at_ms
                .cmp(&b.enqueued_at_ms)
                .then_with(|| a.write_token.cmp(&b.write_token))
        });

        let mut requeued = 0;
        for w in writes {
            if self.requeue_write(
                relay_key,
                w,
                pool_still_tracked,
                location_authorized,
                now_ms,
            ) {
                requeued += 1;
            }
        }
        requeued
    }

    /// Processes an inbound NIP-01 `OK` for a fire-and-forget send: clears any matching in-flight
    /// record and, when `accepted == true`, strips `relay_key` from any queued entry for `event_id`.
    pub fn resolve_fire_and_forget_ok(
        &mut self,
        event_id: &str,
        relay_key: &str,
        accepted: bool,
    ) -> Vec<u64> {
        self.in_flight
            .remove(&(event_id.to_string(), relay_key.to_string()));
        if !accepted {
            return Vec::new();
        }
        let mut completed = Vec::new();
        self.entries.retain_mut(|e| {
            if e.event.id == event_id {
                e.pending_relays.remove(relay_key);
                e.retry_count_by_relay.remove(relay_key);
                if e.pending_relays.is_empty() {
                    completed.push(e.queue_id);
                    return false;
                }
            }
            true
        });
        completed
    }

    pub fn has_in_flight_for(&self, relay_key: &str) -> bool {
        self.in_flight.keys().any(|(_, rk)| rk == relay_key)
    }
}

// ---------------------------------------------------------------------------
// 6. Bounded Pending Gift-Wrap Tracker
// ---------------------------------------------------------------------------

/// Bounded FIFO/LRU set of recently published gift-wrap event IDs for OK-log correlation.
#[derive(Debug, Clone)]
pub struct PendingGiftWrapTracker {
    capacity: usize,
    refresh_on_duplicate: bool,
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl PendingGiftWrapTracker {
    pub fn new(capacity: usize, refresh_on_duplicate: bool) -> Self {
        Self {
            capacity: capacity.max(1),
            refresh_on_duplicate,
            order: VecDeque::new(),
            set: HashSet::new(),
        }
    }

    pub fn register(&mut self, event_id: &str) {
        if event_id.is_empty() {
            return;
        }
        if self.set.contains(event_id) {
            if self.refresh_on_duplicate {
                self.order.retain(|id| id != event_id);
                self.order.push_back(event_id.to_string());
            }
            return;
        }
        if self.order.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        self.order.push_back(event_id.to_string());
        self.set.insert(event_id.to_string());
    }

    pub fn remove(&mut self, event_id: &str) -> bool {
        if self.set.remove(event_id) {
            self.order.retain(|id| id != event_id);
            true
        } else {
            false
        }
    }

    pub fn contains(&self, event_id: &str) -> bool {
        self.set.contains(event_id)
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    pub fn clear(&mut self) {
        self.order.clear();
        self.set.clear();
    }
}
