use std::collections::BTreeSet;

pub use bitchat_wire::RemoteMediaKind;

/// Maximum geohash precision allowed for passive background relay sampling (`City` = 5).
/// Neighborhood (6), Block (7), and Building (8) are never sampled passively on relays.
pub const PASSIVE_SAMPLING_MAX_PRECISION: usize = 5;
/// Exact geohash precisions permitted for `kind 20001` presence heartbeats (Region, Province, City).
pub const PRESENCE_ALLOWED_PRECISIONS: [usize; 3] = [2, 4, 5];
/// Minimum geohash length that triggers a fine-grained location share warning (Neighborhood = 6).
pub const SHARE_PRECISION_WARNING_MIN_LEN: usize = 6;
/// Minimum/maximum randomized presence heartbeat loop interval (40s..=80s).
pub const PRESENCE_INTERVAL_MIN_MS: u64 = 40_000;
pub const PRESENCE_INTERVAL_MAX_MS: u64 = 80_000;
/// Per-channel random decorrelation burst delay between multi-precision heartbeats (2s..=5s).
pub const PRESENCE_DECORRELATION_MIN_MS: u64 = 2_000;
pub const PRESENCE_DECORRELATION_MAX_MS: u64 = 5_000;

const BASE32_GEOHASH_ALPHABET: &[u8; 32] = b"0123456789bcdefghjkmnpqrstuvwxyz";
const MAX_GEOHASH_LEN: usize = 12;

/// Canonical BitChat location channel hierarchy (matches iOS `GeohashChannelLevel` and Android).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum GeohashChannelLevel {
    Region = 2,
    Province = 4,
    City = 5,
    Neighborhood = 6,
    Block = 7,
    Building = 8,
}

impl GeohashChannelLevel {
    pub const fn precision(self) -> usize {
        self as usize
    }

    pub const fn from_precision(precision: usize) -> Option<Self> {
        match precision {
            2 => Some(Self::Region),
            4 => Some(Self::Province),
            5 => Some(Self::City),
            6 => Some(Self::Neighborhood),
            7 => Some(Self::Block),
            8 => Some(Self::Building),
            _ => None,
        }
    }
}

fn canonicalize_geohash_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_GEOHASH_LEN {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.bytes().all(|b| BASE32_GEOHASH_ALPHABET.contains(&b)) {
        Some(lower)
    } else {
        None
    }
}

/// True iff `geohash` is a valid base32 cell (`1..=12` chars) permitted for passive relay sampling (`<= 5`).
pub fn is_passive_sampling_allowed(geohash: &str) -> bool {
    canonicalize_geohash_token(geohash).is_some_and(|g| g.len() <= PASSIVE_SAMPLING_MAX_PRECISION)
}

/// True iff `geohash` is a valid base32 cell at one of the allowed presence precisions (`{2, 4, 5}`).
pub fn is_presence_precision_allowed(geohash: &str) -> bool {
    canonicalize_geohash_token(geohash)
        .is_some_and(|g| PRESENCE_ALLOWED_PRECISIONS.contains(&g.len()))
}

/// True iff sharing `geohash` should display a precision privacy warning (precision `>= 6`).
pub fn should_warn_share_precision(geohash: &str) -> bool {
    canonicalize_geohash_token(geohash).is_some_and(|g| g.len() >= SHARE_PRECISION_WARNING_MIN_LEN)
}

/// Compute the deduplicated, lowercased list of geohash cells eligible for passive background
/// sampling on Nostr relays:
/// - Live `available_geohashes` are included ONLY when `allow_live_location == true` AND capped at
///   precision `<= 5` (`Region`, `Province`, `City`) — never leaking Neighborhood (6), Block (7),
///   or Building (8) cells passively to relays.
/// - Explicit `bookmarked_geohashes` are always eligible at any valid precision (`1..=12`).
/// - `active_geohash` (if currently open) is excluded to avoid duplicate subscriptions.
pub fn filter_passive_sampling_targets(
    available_geohashes: &[String],
    bookmarked_geohashes: &[String],
    active_geohash: Option<&str>,
    allow_live_location: bool,
) -> Vec<String> {
    let active_norm = active_geohash.and_then(canonicalize_geohash_token);
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    if allow_live_location {
        for raw in available_geohashes {
            if let Some(gh) = canonicalize_geohash_token(raw) {
                if gh.len() <= PASSIVE_SAMPLING_MAX_PRECISION
                    && active_norm.as_deref() != Some(gh.as_str())
                    && seen.insert(gh.clone())
                {
                    out.push(gh);
                }
            }
        }
    }

    for raw in bookmarked_geohashes {
        if let Some(gh) = canonicalize_geohash_token(raw) {
            if active_norm.as_deref() != Some(gh.as_str()) && seen.insert(gh.clone()) {
                out.push(gh);
            }
        }
    }

    out
}

/// Compute the deduplicated, lowercased list of geohash cells eligible for `kind 20001` presence
/// heartbeats: strictly `{2, 4, 5}`, foreground-only, and live-location-only.
pub fn filter_presence_targets(
    available_geohashes: &[String],
    allow_live_location: bool,
    is_foreground: bool,
) -> Vec<String> {
    if !allow_live_location || !is_foreground {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in available_geohashes {
        if let Some(gh) = canonicalize_geohash_token(raw) {
            if PRESENCE_ALLOWED_PRECISIONS.contains(&gh.len()) && seen.insert(gh.clone()) {
                out.push(gh);
            }
        }
    }
    out
}

/// Format an opaque wire subscription ID `"<prefix>-<12 lowercase hex>"` from 6 random bytes,
/// matching iOS `GeohashSubscriptionManager.makeOpaqueSubscriptionID` so cleartext geohash cells
/// never appear in NIP-01 `REQ`/`CLOSE` subscription IDs.
pub fn format_opaque_subscription_id(prefix: &str, random_bytes: &[u8; 6]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let clean_prefix: String = prefix
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    let effective_prefix = if clean_prefix.is_empty() {
        "sub"
    } else {
        clean_prefix.as_str()
    };
    let mut out = String::with_capacity(effective_prefix.len() + 1 + 12);
    out.push_str(effective_prefix);
    out.push('-');
    for &b in random_bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// Live-Location Consent Epoch Token State Machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveLocationTransition {
    pub changed: bool,
    pub revoked: bool,
    pub generation: i64,
}

/// Monotonic consent-epoch token state machine for live-location network/geocoding gating
/// (defaults to `enabled = false` fail-closed).
#[derive(Debug, Clone)]
pub struct LiveLocationAccessPolicy {
    enabled: bool,
    generation: i64,
}

impl Default for LiveLocationAccessPolicy {
    fn default() -> Self {
        Self::new(false)
    }
}

impl LiveLocationAccessPolicy {
    pub fn new(initial_enabled: bool) -> Self {
        Self {
            enabled: initial_enabled,
            generation: 1,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn current_generation(&self) -> i64 {
        self.generation
    }

    /// Update live-location permission/toggle state. Bumps the generation epoch whenever state
    /// changes so in-flight callbacks, geocodes, and relay operations captured before the change
    /// are fenced off immediately.
    pub fn set_enabled(&mut self, enabled: bool) -> LiveLocationTransition {
        if self.enabled == enabled {
            return LiveLocationTransition {
                changed: false,
                revoked: false,
                generation: self.generation,
            };
        }
        let was_enabled = self.enabled;
        self.enabled = enabled;
        self.generation = self.generation.saturating_add(1);
        LiveLocationTransition {
            changed: true,
            revoked: was_enabled && !enabled,
            generation: self.generation,
        }
    }

    /// Unconditionally bump the generation epoch (e.g. on panic wipe or explicit refresh reset).
    pub fn invalidate(&mut self) -> i64 {
        self.generation = self.generation.saturating_add(1);
        self.generation
    }

    /// Capture a live-location consent token if currently enabled, else `None`.
    pub fn capture_token(&self) -> Option<i64> {
        self.enabled.then_some(self.generation)
    }

    /// Returns `true` iff an action tagged with `token` is permitted:
    /// - `None` (non-live action: account DM, manual teleport, bookmark) -> always permitted.
    /// - `Some(t)` (live-location action) -> permitted iff `enabled && t == generation`.
    pub fn accepts_token(&self, token: Option<i64>) -> bool {
        match token {
            None => true,
            Some(t) => self.enabled && t == self.generation,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSubscriptionRevocationPlan {
    /// Shared relays that also carry non-live subscriptions: send `CLOSE` for the live sub, keep socket.
    pub close_on_shared_relays: Vec<String>,
    /// Live-only relays carrying no non-live subscriptions: disconnect sockets immediately.
    pub disconnect_live_only_relays: Vec<String>,
}

/// Partition the relay set of revoked live-location subscriptions into shared relays (send `CLOSE`)
/// vs live-only relays (disconnect immediately), matching Android `NostrLiveSubscriptionPrivacy`.
pub fn plan_live_subscription_revocation(
    relays_for_live_subs: &[String],
    relays_used_by_non_live_subs: &[String],
) -> LiveSubscriptionRevocationPlan {
    let mut non_live: BTreeSet<&str> = BTreeSet::new();
    for r in relays_used_by_non_live_subs {
        non_live.insert(r.as_str());
    }
    let mut live_unique: BTreeSet<&str> = BTreeSet::new();
    for r in relays_for_live_subs {
        if !r.is_empty() {
            live_unique.insert(r.as_str());
        }
    }
    let mut close_on_shared_relays = Vec::new();
    let mut disconnect_live_only_relays = Vec::new();
    for relay in live_unique {
        if non_live.contains(relay) {
            close_on_shared_relays.push(relay.to_string());
        } else {
            disconnect_live_only_relays.push(relay.to_string());
        }
    }
    LiveSubscriptionRevocationPlan {
        close_on_shared_relays,
        disconnect_live_only_relays,
    }
}

// ---------------------------------------------------------------------------
// Privacy Mode Matrix (`Everyday` vs `Stealth`, PRV-1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrivacyMode {
    Everyday,
    Stealth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivacyUserPreferences {
    pub tor_enabled: bool,
    pub persist_private_history: bool,
    pub send_read_receipts: bool,
    pub hide_app_switcher_screen: bool,
    pub bridge_enabled: bool,
    pub crew_location_sharing_enabled: bool,
    pub wifi_aware_enabled: bool,
    pub live_voice_auto_play_enabled: bool,
}

impl Default for PrivacyUserPreferences {
    fn default() -> Self {
        Self {
            tor_enabled: true,
            persist_private_history: true,
            send_read_receipts: true,
            hide_app_switcher_screen: true,
            bridge_enabled: false,
            crew_location_sharing_enabled: false,
            wifi_aware_enabled: true,
            live_voice_auto_play_enabled: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectivePrivacyPolicy {
    pub mode: PrivacyMode,
    pub force_tor: bool,
    pub tor_enabled: bool,
    pub persist_private_history: bool,
    pub send_read_receipts: bool,
    pub allow_dm_relay_list_publish: bool,
    pub allow_nostr_route_exchange: bool,
    pub allow_bridge: bool,
    pub allow_clearnet_geocoding: bool,
    pub allow_crew_location_sharing: bool,
    pub allow_wifi_bulk_or_triband: bool,
    pub hide_notification_previews: bool,
    pub allow_nearby_notifications: bool,
    pub hide_app_switcher_screen: bool,
    pub disable_keyboard_learning: bool,
    pub allow_live_voice_auto_play: bool,
    pub allow_remote_media_auto_fetch: bool,
    pub triple_tap_panic_armed: bool,
}

/// Evaluate the effective PRV-1 privacy policy matrix from `PrivacyMode` (`Everyday` / `Stealth`)
/// and user preferences, enforcing fail-closed Stealth overrides identically on iOS and Android.
pub const fn effective_privacy_policy(
    mode: PrivacyMode,
    prefs: PrivacyUserPreferences,
) -> EffectivePrivacyPolicy {
    match mode {
        PrivacyMode::Stealth => EffectivePrivacyPolicy {
            mode: PrivacyMode::Stealth,
            force_tor: true,
            tor_enabled: true,
            persist_private_history: false,
            send_read_receipts: false,
            allow_dm_relay_list_publish: false,
            allow_nostr_route_exchange: false,
            allow_bridge: false,
            allow_clearnet_geocoding: false,
            allow_crew_location_sharing: false,
            allow_wifi_bulk_or_triband: false,
            hide_notification_previews: true,
            allow_nearby_notifications: false,
            hide_app_switcher_screen: true,
            disable_keyboard_learning: true,
            allow_live_voice_auto_play: false,
            allow_remote_media_auto_fetch: false,
            triple_tap_panic_armed: true,
        },
        PrivacyMode::Everyday => EffectivePrivacyPolicy {
            mode: PrivacyMode::Everyday,
            force_tor: false,
            tor_enabled: prefs.tor_enabled,
            persist_private_history: prefs.persist_private_history,
            send_read_receipts: prefs.send_read_receipts,
            allow_dm_relay_list_publish: true,
            allow_nostr_route_exchange: true,
            allow_bridge: prefs.bridge_enabled,
            allow_clearnet_geocoding: true,
            allow_crew_location_sharing: prefs.crew_location_sharing_enabled,
            allow_wifi_bulk_or_triband: prefs.wifi_aware_enabled,
            hide_notification_previews: !prefs.persist_private_history,
            allow_nearby_notifications: true,
            hide_app_switcher_screen: !prefs.persist_private_history
                || prefs.hide_app_switcher_screen,
            disable_keyboard_learning: !prefs.persist_private_history,
            allow_live_voice_auto_play: prefs.live_voice_auto_play_enabled,
            allow_remote_media_auto_fetch: true,
            triple_tap_panic_armed: false,
        },
    }
}

/// Switching from `Everyday` to `Stealth` must wipe all persisted private history, route stores,
/// managed media, and Cashu metadata.
pub const fn should_wipe_persisted_state_on_transition(from: PrivacyMode, to: PrivacyMode) -> bool {
    matches!((from, to), (PrivacyMode::Everyday, PrivacyMode::Stealth))
}

/// Panic wipe preserves `Stealth` mode so a user wiping from Stealth never silently downgrades to Everyday.
pub const fn panic_wipe_next_mode(current: PrivacyMode) -> PrivacyMode {
    current
}

// ---------------------------------------------------------------------------
// Remote-Media Rendering & Auto-Fetch Policy (Stealth + Channel + Sender)
// ---------------------------------------------------------------------------

/// Channel context in which a remote-media reference appears.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RemoteMediaChannelKind {
    PublicMesh,
    PublicGeohash,
    GeohashDm,
    PrivateDm,
    PrivateGroup,
}

/// Returns `true` iff a remote-media reference may be rendered as an interactive media bubble
/// rather than plain text (never in public channels; requires private message + private/geohash DM
/// or private group channel).
pub const fn remote_media_allows_rendering(
    is_private: bool,
    channel: RemoteMediaChannelKind,
) -> bool {
    is_private
        && matches!(
            channel,
            RemoteMediaChannelKind::PrivateDm
                | RemoteMediaChannelKind::PrivateGroup
                | RemoteMediaChannelKind::GeohashDm
        )
}

/// Returns `true` iff a remote-media attachment may be auto-fetched without an explicit tap.
///
/// Enforces fail-closed rules identically on iOS and Android:
/// - Never auto-fetches when rendering is disallowed (public mesh/geohash or non-private row).
/// - Never auto-fetches generic `File` attachments (tap-to-download only).
/// - Never auto-fetches in `PrivacyMode::Stealth` (PRV-1: prevents involuntary external fetches).
/// - In `GeohashDm` (untrusted ephemeral DM), auto-fetches ONLY messages sent by the local user.
/// - In `PrivateDm` and `PrivateGroup`, auto-fetches when sent by the local user or a trusted peer.
pub const fn remote_media_allows_auto_fetch(
    is_private: bool,
    channel: RemoteMediaChannelKind,
    media_kind: RemoteMediaKind,
    is_sent_by_current_user: bool,
    is_trusted_peer: bool,
    mode: PrivacyMode,
) -> bool {
    if !remote_media_allows_rendering(is_private, channel) {
        return false;
    }
    if matches!(media_kind, RemoteMediaKind::File) {
        return false;
    }
    if matches!(mode, PrivacyMode::Stealth) {
        return false;
    }
    match channel {
        RemoteMediaChannelKind::GeohashDm => is_sent_by_current_user,
        RemoteMediaChannelKind::PrivateDm | RemoteMediaChannelKind::PrivateGroup => {
            is_sent_by_current_user || is_trusted_peer
        }
        RemoteMediaChannelKind::PublicMesh | RemoteMediaChannelKind::PublicGeohash => false,
    }
}

#[cfg(test)]
mod remote_media_policy_tests {
    use super::*;

    #[test]
    fn stealth_mode_and_public_channels_never_auto_fetch() {
        for channel in [
            RemoteMediaChannelKind::PublicMesh,
            RemoteMediaChannelKind::PublicGeohash,
            RemoteMediaChannelKind::GeohashDm,
            RemoteMediaChannelKind::PrivateDm,
            RemoteMediaChannelKind::PrivateGroup,
        ] {
            for kind in [
                RemoteMediaKind::Image,
                RemoteMediaKind::Audio,
                RemoteMediaKind::File,
            ] {
                assert!(!remote_media_allows_auto_fetch(
                    true,
                    channel,
                    kind,
                    true,
                    true,
                    PrivacyMode::Stealth,
                ));
            }
        }

        // Public channels never render or auto-fetch even in Everyday mode.
        assert!(!remote_media_allows_rendering(
            true,
            RemoteMediaChannelKind::PublicMesh
        ));
        assert!(!remote_media_allows_rendering(
            true,
            RemoteMediaChannelKind::PublicGeohash
        ));
        assert!(!remote_media_allows_rendering(
            false,
            RemoteMediaChannelKind::PrivateDm
        ));

        // Geohash DM renders, auto-fetches ONLY own messages.
        assert!(remote_media_allows_rendering(
            true,
            RemoteMediaChannelKind::GeohashDm
        ));
        assert!(remote_media_allows_auto_fetch(
            true,
            RemoteMediaChannelKind::GeohashDm,
            RemoteMediaKind::Image,
            true,
            false,
            PrivacyMode::Everyday,
        ));
        assert!(!remote_media_allows_auto_fetch(
            true,
            RemoteMediaChannelKind::GeohashDm,
            RemoteMediaKind::Image,
            false,
            true,
            PrivacyMode::Everyday,
        ));

        // Private DM/Group auto-fetches trusted peers or self for Image/Audio, never File.
        assert!(remote_media_allows_auto_fetch(
            true,
            RemoteMediaChannelKind::PrivateDm,
            RemoteMediaKind::Audio,
            false,
            true,
            PrivacyMode::Everyday,
        ));
        assert!(!remote_media_allows_auto_fetch(
            true,
            RemoteMediaChannelKind::PrivateDm,
            RemoteMediaKind::Audio,
            false,
            false,
            PrivacyMode::Everyday,
        ));
        assert!(!remote_media_allows_auto_fetch(
            true,
            RemoteMediaChannelKind::PrivateGroup,
            RemoteMediaKind::File,
            true,
            true,
            PrivacyMode::Everyday,
        ));
    }
}
