use std::sync::Mutex;

use bitchat_nostr::keys::random_bytes;
use bitchat_protocol as protocol;

use crate::nostr::NostrError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PrivacyModeFfi {
    Everyday,
    Stealth,
}

impl From<PrivacyModeFfi> for protocol::PrivacyMode {
    fn from(m: PrivacyModeFfi) -> Self {
        match m {
            PrivacyModeFfi::Everyday => Self::Everyday,
            PrivacyModeFfi::Stealth => Self::Stealth,
        }
    }
}

impl From<protocol::PrivacyMode> for PrivacyModeFfi {
    fn from(m: protocol::PrivacyMode) -> Self {
        match m {
            protocol::PrivacyMode::Everyday => Self::Everyday,
            protocol::PrivacyMode::Stealth => Self::Stealth,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct PrivacyUserPreferencesFfi {
    pub tor_enabled: bool,
    pub persist_private_history: bool,
    pub send_read_receipts: bool,
    pub hide_app_switcher_screen: bool,
    pub bridge_enabled: bool,
    pub crew_location_sharing_enabled: bool,
    pub wifi_aware_enabled: bool,
    pub live_voice_auto_play_enabled: bool,
}

impl From<PrivacyUserPreferencesFfi> for protocol::PrivacyUserPreferences {
    fn from(p: PrivacyUserPreferencesFfi) -> Self {
        Self {
            tor_enabled: p.tor_enabled,
            persist_private_history: p.persist_private_history,
            send_read_receipts: p.send_read_receipts,
            hide_app_switcher_screen: p.hide_app_switcher_screen,
            bridge_enabled: p.bridge_enabled,
            crew_location_sharing_enabled: p.crew_location_sharing_enabled,
            wifi_aware_enabled: p.wifi_aware_enabled,
            live_voice_auto_play_enabled: p.live_voice_auto_play_enabled,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct EffectivePrivacyPolicyFfi {
    pub mode: PrivacyModeFfi,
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

impl From<protocol::EffectivePrivacyPolicy> for EffectivePrivacyPolicyFfi {
    fn from(e: protocol::EffectivePrivacyPolicy) -> Self {
        Self {
            mode: e.mode.into(),
            force_tor: e.force_tor,
            tor_enabled: e.tor_enabled,
            persist_private_history: e.persist_private_history,
            send_read_receipts: e.send_read_receipts,
            allow_dm_relay_list_publish: e.allow_dm_relay_list_publish,
            allow_nostr_route_exchange: e.allow_nostr_route_exchange,
            allow_bridge: e.allow_bridge,
            allow_clearnet_geocoding: e.allow_clearnet_geocoding,
            allow_crew_location_sharing: e.allow_crew_location_sharing,
            allow_wifi_bulk_or_triband: e.allow_wifi_bulk_or_triband,
            hide_notification_previews: e.hide_notification_previews,
            allow_nearby_notifications: e.allow_nearby_notifications,
            hide_app_switcher_screen: e.hide_app_switcher_screen,
            disable_keyboard_learning: e.disable_keyboard_learning,
            allow_live_voice_auto_play: e.allow_live_voice_auto_play,
            allow_remote_media_auto_fetch: e.allow_remote_media_auto_fetch,
            triple_tap_panic_armed: e.triple_tap_panic_armed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct LiveLocationTransitionFfi {
    pub changed: bool,
    pub revoked: bool,
    pub generation: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LiveSubscriptionRevocationPlanFfi {
    pub close_on_shared_relays: Vec<String>,
    pub disconnect_live_only_relays: Vec<String>,
}

#[uniffi::export]
pub fn privacy_is_passive_sampling_allowed(geohash: String) -> bool {
    protocol::is_passive_sampling_allowed(&geohash)
}

#[uniffi::export]
pub fn privacy_is_presence_precision_allowed(geohash: String) -> bool {
    protocol::is_presence_precision_allowed(&geohash)
}

#[uniffi::export]
pub fn privacy_should_warn_share_precision(geohash: String) -> bool {
    protocol::should_warn_share_precision(&geohash)
}

#[uniffi::export]
pub fn privacy_filter_passive_sampling_targets(
    available_geohashes: Vec<String>,
    bookmarked_geohashes: Vec<String>,
    active_geohash: Option<String>,
    allow_live_location: bool,
) -> Vec<String> {
    protocol::filter_passive_sampling_targets(
        &available_geohashes,
        &bookmarked_geohashes,
        active_geohash.as_deref(),
        allow_live_location,
    )
}

#[uniffi::export]
pub fn privacy_filter_presence_targets(
    available_geohashes: Vec<String>,
    allow_live_location: bool,
    is_foreground: bool,
) -> Vec<String> {
    protocol::filter_presence_targets(&available_geohashes, allow_live_location, is_foreground)
}

#[uniffi::export]
pub fn privacy_generate_opaque_subscription_id(prefix: String) -> Result<String, NostrError> {
    let mut rnd = [0u8; 6];
    random_bytes(&mut rnd)?;
    Ok(protocol::format_opaque_subscription_id(&prefix, &rnd))
}

#[uniffi::export]
pub fn privacy_plan_live_subscription_revocation(
    relays_for_live_subs: Vec<String>,
    relays_used_by_non_live_subs: Vec<String>,
) -> LiveSubscriptionRevocationPlanFfi {
    let plan = protocol::plan_live_subscription_revocation(
        &relays_for_live_subs,
        &relays_used_by_non_live_subs,
    );
    LiveSubscriptionRevocationPlanFfi {
        close_on_shared_relays: plan.close_on_shared_relays,
        disconnect_live_only_relays: plan.disconnect_live_only_relays,
    }
}

#[uniffi::export]
pub fn privacy_effective_policy(
    mode: PrivacyModeFfi,
    prefs: PrivacyUserPreferencesFfi,
) -> EffectivePrivacyPolicyFfi {
    protocol::effective_privacy_policy(mode.into(), prefs.into()).into()
}

#[uniffi::export]
pub fn privacy_should_wipe_on_transition(from: PrivacyModeFfi, to: PrivacyModeFfi) -> bool {
    protocol::should_wipe_persisted_state_on_transition(from.into(), to.into())
}

#[uniffi::export]
pub fn privacy_panic_wipe_next_mode(current: PrivacyModeFfi) -> PrivacyModeFfi {
    protocol::panic_wipe_next_mode(current.into()).into()
}

#[derive(Default, uniffi::Object)]
pub struct LiveLocationAccessPolicy {
    inner: Mutex<protocol::LiveLocationAccessPolicy>,
}

#[uniffi::export]
impl LiveLocationAccessPolicy {
    #[uniffi::constructor]
    pub fn new(initial_enabled: bool) -> Self {
        Self {
            inner: Mutex::new(protocol::LiveLocationAccessPolicy::new(initial_enabled)),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.lock().unwrap().is_enabled()
    }

    pub fn current_generation(&self) -> i64 {
        self.inner.lock().unwrap().current_generation()
    }

    pub fn set_enabled(&self, enabled: bool) -> LiveLocationTransitionFfi {
        let t = self.inner.lock().unwrap().set_enabled(enabled);
        LiveLocationTransitionFfi {
            changed: t.changed,
            revoked: t.revoked,
            generation: t.generation,
        }
    }

    pub fn invalidate(&self) -> i64 {
        self.inner.lock().unwrap().invalidate()
    }

    pub fn capture_token(&self) -> Option<i64> {
        self.inner.lock().unwrap().capture_token()
    }

    pub fn accepts_token(&self, token: Option<i64>) -> bool {
        self.inner.lock().unwrap().accepts_token(token)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RemoteMediaChannelKindFfi {
    PublicMesh,
    PublicGeohash,
    GeohashDm,
    PrivateDm,
    PrivateGroup,
}

impl From<RemoteMediaChannelKindFfi> for protocol::RemoteMediaChannelKind {
    fn from(c: RemoteMediaChannelKindFfi) -> Self {
        match c {
            RemoteMediaChannelKindFfi::PublicMesh => Self::PublicMesh,
            RemoteMediaChannelKindFfi::PublicGeohash => Self::PublicGeohash,
            RemoteMediaChannelKindFfi::GeohashDm => Self::GeohashDm,
            RemoteMediaChannelKindFfi::PrivateDm => Self::PrivateDm,
            RemoteMediaChannelKindFfi::PrivateGroup => Self::PrivateGroup,
        }
    }
}

#[uniffi::export]
pub fn privacy_remote_media_allows_rendering(
    is_private: bool,
    channel: RemoteMediaChannelKindFfi,
) -> bool {
    protocol::remote_media_allows_rendering(is_private, channel.into())
}

#[uniffi::export]
pub fn privacy_remote_media_allows_auto_fetch(
    is_private: bool,
    channel: RemoteMediaChannelKindFfi,
    media_kind: crate::RemoteMediaKind,
    is_sent_by_current_user: bool,
    is_trusted_peer: bool,
    mode: PrivacyModeFfi,
) -> bool {
    protocol::remote_media_allows_auto_fetch(
        is_private,
        channel.into(),
        media_kind.into(),
        is_sent_by_current_user,
        is_trusted_peer,
        mode.into(),
    )
}
