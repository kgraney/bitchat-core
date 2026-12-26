//! Nostr social layer: sanitized NIP-01 `kind 0` profiles & bounded cache, global `kind 1` notes,
//! private local-only follows registry, and merged Saved Places + Following `HomeFeedSession`,
//! matching iOS `NostrProtocol+MeshBridge.swift`, `NostrProfileStore.swift`,
//! `NostrFollowsStore.swift`, and `HomeFeedManager.swift`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use serde::Serialize;

use crate::bech32::encode_npub;
use crate::error::NostrError;
use crate::event::{EventKind, NostrEvent};
use crate::geohash::is_valid_geohash;
use crate::keys::{decode_hex_32, derive_xonly_public_key_hex};
use crate::place_feed::{
    encode_imeta_tag, is_valid_hex_identifier, organize_place_feed_posts,
    parse_expiration_epoch_secs, parse_media_attachments, parse_thread_reference,
    place_feed_normalize_pubkey_hex as normalize_pubkey_hex, sanitize_place_feed_nickname,
    validated_pow_difficulty, PlaceFeedFilter, PlaceFeedMediaAttachment, PlaceFeedPostSummary,
    PlaceFeedSort, PlaceFeedThreadReference, PLACE_FEED_MAX_ATTACHMENTS_PER_NOTE,
    PLACE_FEED_MAX_CONTENT_CHARS,
};
use crate::place_feed_session::PlaceFeedPost;

pub const PROFILE_METADATA_MAX_BYTES: usize = 8 * 1024;
pub const PROFILE_NAME_MAX_CHARS: usize = 64;
pub const PROFILE_ABOUT_MAX_CHARS: usize = 280;
pub const PROFILE_NIP05_MAX_CHARS: usize = 120;
pub const PROFILE_CACHE_MAX_ENTRIES: usize = 500;
pub const PROFILE_FETCH_COOLDOWN_SECS: i64 = 10 * 60;
pub const PROFILE_FETCH_BATCH_SIZE: usize = 64;

pub const FOLLOWS_MAX_EXPLICIT: usize = 250;
pub const FOLLOWS_MAX_SOURCE_GEOHASHES: usize = 4;

pub const HOME_FEED_MAX_SUBSCRIBED_PLACES: usize = 12;
pub const HOME_FEED_MAX_SUBSCRIBED_FOLLOWED_PLACES: usize = 12;
pub const HOME_FEED_MAX_FOLLOWING_NOTES: usize = 300;
pub const HOME_FEED_MAX_FOLLOWING_REPLY_THREADS: usize = 300;
pub const HOME_FEED_MAX_FOLLOWING_REPLIES_PER_THREAD: usize = 100;
pub const HOME_FEED_MAX_REQUESTED_PROFILE_PUBKEYS: usize = 1_000;
pub const HOME_FEED_MAX_DELETED_FOLLOWING_IDS: usize = 500;
pub const HOME_FEED_CLOCK_SKEW_SECS: i64 = 60 * 60;

// ---------------------------------------------------------------------------
// NIP-01 Kind-0 Profile Metadata (Tor-Safe: Never Fetches `picture`/`banner`)
// ---------------------------------------------------------------------------

/// Sanitized NIP-01 `kind 0` profile metadata intentionally omitting `picture`/`banner` URLs.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub about: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nip05: Option<String>,
}

impl ProfileMetadata {
    pub fn from_json_value(v: &serde_json::Value) -> Option<Self> {
        let obj = v.as_object()?;
        let opt = |k: &str| obj.get(k).and_then(|x| x.as_str()).map(ToOwned::to_owned);
        Some(Self {
            name: opt("name"),
            display_name: opt("display_name"),
            about: opt("about"),
            nip05: opt("nip05"),
        })
    }
    pub fn preferred_name(&self) -> Option<&str> {
        self.display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    }

    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.display_name.is_none()
            && self.about.is_none()
            && self.nip05.is_none()
    }
}

fn sanitize_metadata_field(
    raw: Option<&str>,
    max_chars: usize,
    allow_newlines: bool,
) -> Option<String> {
    let raw = raw?;
    let cleaned: String = raw
        .chars()
        .filter(|&c| {
            if allow_newlines {
                !c.is_control() || c == '\n' || c == '\r'
            } else {
                !c.is_control() && c != '\n' && c != '\r'
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(max_chars).collect())
}

/// Builds and signs a NIP-01 `kind 0` profile metadata event with canonical sorted JSON keys.
pub fn create_metadata_event(
    profile: &ProfileMetadata,
    signing_privkey_hex: &str,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let priv_bytes = decode_hex_32(signing_privkey_hex, NostrError::InvalidPrivateKey)?;
    let pubkey_hex = derive_xonly_public_key_hex(signing_privkey_hex)?;

    let mut payload: BTreeMap<&str, String> = BTreeMap::new();
    if let Some(name) =
        sanitize_metadata_field(profile.name.as_deref(), PROFILE_NAME_MAX_CHARS, false)
    {
        payload.insert("name", name);
    }
    if let Some(dn) = sanitize_metadata_field(
        profile.display_name.as_deref(),
        PROFILE_NAME_MAX_CHARS,
        false,
    ) {
        payload.insert("display_name", dn);
    }
    if let Some(about) =
        sanitize_metadata_field(profile.about.as_deref(), PROFILE_ABOUT_MAX_CHARS, true)
    {
        payload.insert("about", about);
    }
    if let Some(nip05) =
        sanitize_metadata_field(profile.nip05.as_deref(), PROFILE_NIP05_MAX_CHARS, false)
    {
        payload.insert("nip05", nip05);
    }
    let content =
        serde_json::to_string(&payload).map_err(|e| NostrError::InvalidJson(e.to_string()))?;
    let event = NostrEvent::new(
        pubkey_hex,
        created_at_secs,
        EventKind::Metadata.as_u32(),
        Vec::new(),
        content,
    );
    event.sign(&priv_bytes)
}

/// Parses and sanitizes a NIP-01 `kind 0` profile metadata event (enforcing the 8 KiB cap).
pub fn parse_metadata_event(event: &NostrEvent) -> Option<ProfileMetadata> {
    if event.kind != EventKind::Metadata.as_u32()
        || event.content.len() > PROFILE_METADATA_MAX_BYTES
    {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(&event.content).ok()?;
    let obj = val.as_object()?;
    let name = sanitize_metadata_field(
        obj.get("name").and_then(|v| v.as_str()),
        PROFILE_NAME_MAX_CHARS,
        false,
    );
    let display_name = sanitize_metadata_field(
        obj.get("display_name").and_then(|v| v.as_str()),
        PROFILE_NAME_MAX_CHARS,
        false,
    );
    let about = sanitize_metadata_field(
        obj.get("about").and_then(|v| v.as_str()),
        PROFILE_ABOUT_MAX_CHARS,
        true,
    );
    let nip05 = sanitize_metadata_field(
        obj.get("nip05").and_then(|v| v.as_str()),
        PROFILE_NIP05_MAX_CHARS,
        false,
    );
    let meta = ProfileMetadata {
        name,
        display_name,
        about,
        nip05,
    };
    (!meta.is_empty()).then_some(meta)
}

// ---------------------------------------------------------------------------
// Global (Non-Geohash) Kind-1 Public Text Notes
// ---------------------------------------------------------------------------

/// Creates and signs a global (non-geohash) `kind 1` text note for an opt-in persistent handle.
#[allow(clippy::too_many_arguments)]
pub fn create_public_text_note(
    content: &str,
    signing_privkey_hex: &str,
    nickname: Option<&str>,
    expires_at_secs: Option<i64>,
    reply_to: Option<&PlaceFeedThreadReference>,
    attachments: &[PlaceFeedMediaAttachment],
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let priv_bytes = decode_hex_32(signing_privkey_hex, NostrError::InvalidPrivateKey)?;
    let pubkey_hex = derive_xonly_public_key_hex(signing_privkey_hex)?;

    let mut tags: Vec<Vec<String>> = Vec::new();
    if let Some(nick) = nickname.map(str::trim).filter(|s| !s.is_empty()) {
        tags.push(vec!["n".to_string(), nick.to_string()]);
    }
    if let Some(exp) = expires_at_secs {
        tags.push(vec!["expiration".to_string(), exp.to_string()]);
    }
    if let Some(r) = reply_to {
        let root = r.root_event_id.trim().to_ascii_lowercase();
        if is_valid_hex_identifier(&root) {
            tags.push(vec![
                "e".to_string(),
                root.clone(),
                String::new(),
                "root".to_string(),
            ]);
            if let Some(reply_id) = r.reply_event_id.as_deref() {
                let norm = reply_id.trim().to_ascii_lowercase();
                if norm != root && is_valid_hex_identifier(&norm) {
                    tags.push(vec![
                        "e".to_string(),
                        norm,
                        String::new(),
                        "reply".to_string(),
                    ]);
                }
            }
            if let Some(author) = r.reply_author_pubkey.as_deref() {
                let norm = author.trim().to_ascii_lowercase();
                if is_valid_hex_identifier(&norm) {
                    tags.push(vec!["p".to_string(), norm]);
                }
            }
        }
    }
    for att in attachments.iter().take(PLACE_FEED_MAX_ATTACHMENTS_PER_NOTE) {
        tags.push(encode_imeta_tag(att));
    }

    let event = NostrEvent::new(
        pubkey_hex,
        created_at_secs,
        EventKind::TextNote.as_u32(),
        tags,
        content,
    );
    event.sign(&priv_bytes)
}

/// Parses a `kind 1` note (global or geohash-tagged) for Home Feed ingestion.
pub fn parse_public_text_note(event: &NostrEvent, now_secs: i64) -> Option<PlaceFeedPost> {
    if event.kind != EventKind::TextNote.as_u32()
        || event.content.chars().count() > PLACE_FEED_MAX_CONTENT_CHARS
    {
        return None;
    }
    let mut geohash = String::new();
    let mut nickname: Option<String> = None;
    let mut expires_at_secs: Option<i64> = None;
    let mut is_teleported = false;

    for tag in &event.tags {
        if tag.len() < 2 {
            continue;
        }
        match tag[0].to_ascii_lowercase().as_str() {
            "g" if geohash.is_empty() => {
                geohash = tag[1].trim().to_ascii_lowercase();
            }
            "n" if nickname.is_none() => {
                nickname = sanitize_place_feed_nickname(&tag[1]);
            }
            "expiration" if expires_at_secs.is_none() => {
                expires_at_secs = parse_expiration_epoch_secs(&tag[1]);
            }
            "t" if tag[1].eq_ignore_ascii_case("teleport") => {
                is_teleported = true;
            }
            _ => {}
        }
    }

    if let Some(exp) = expires_at_secs {
        if exp <= now_secs {
            return None;
        }
    }
    let latest_accepted = now_secs.saturating_add(HOME_FEED_CLOCK_SKEW_SECS);
    let created_at_secs = event.created_at.min(latest_accepted);
    let thread_ref = parse_thread_reference(&event.tags);
    let pow_difficulty = validated_pow_difficulty(&event.id, &event.tags);
    let attachments = parse_media_attachments(&event.tags);

    Some(PlaceFeedPost {
        id: event.id.to_ascii_lowercase(),
        pubkey: event.pubkey.to_ascii_lowercase(),
        content: event.content.clone(),
        created_at_secs,
        nickname,
        geohash,
        expires_at_secs,
        is_urgent: false,
        root_event_id: thread_ref.as_ref().map(|t| t.root_event_id.clone()),
        reply_to_event_id: thread_ref.and_then(|t| t.reply_event_id),
        pow_difficulty,
        is_teleported,
        attachments,
    })
}

// ---------------------------------------------------------------------------
// Bounded Remote Kind-0 Profile Cache (`NostrProfileCache`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedProfile {
    pub metadata: ProfileMetadata,
    pub created_at_secs: i64,
}

/// Sans-I/O bounded in-memory `kind 0` profile cache with 500-entry FIFO eviction,
/// 10-minute per-pubkey fetch cooldown, 64-pubkey `REQ` batching, and offline retry queue.
#[derive(Debug, Default, Clone)]
pub struct NostrProfileCache {
    profiles: HashMap<String, CachedProfile>,
    fetch_order: VecDeque<String>,
    last_requested_at: HashMap<String, i64>,
    last_requested_order: VecDeque<(String, i64)>,
    pending_retry_pubkeys: HashSet<String>,
}

impl NostrProfileCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    pub fn profile(&self, pubkey_hex: &str) -> Option<&ProfileMetadata> {
        self.profiles
            .get(&pubkey_hex.to_ascii_lowercase())
            .map(|c| &c.metadata)
    }

    pub fn display_name(&self, pubkey_hex: &str, fallback_nickname: Option<&str>) -> String {
        if let Some(pref) = self
            .profile(pubkey_hex)
            .and_then(ProfileMetadata::preferred_name)
        {
            return pref.to_string();
        }
        fallback_nickname
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("anon")
            .to_string()
    }

    /// Selects up to 64 unique normalized pubkeys that are outside the 10-minute cooldown,
    /// recording their request timestamps.
    pub fn plan_fetch_batch(&mut self, pubkeys: &[String], now_secs: i64) -> Vec<String> {
        let mut to_fetch = Vec::new();
        let mut seen = HashSet::new();
        for raw in pubkeys {
            let Some(hex) = normalize_pubkey_hex(raw) else {
                continue;
            };
            if !seen.insert(hex.clone()) {
                continue;
            }
            if let Some(&last) = self.last_requested_at.get(&hex) {
                let elapsed = i128::from(now_secs) - i128::from(last);
                if elapsed >= 0 && elapsed < i128::from(PROFILE_FETCH_COOLDOWN_SECS) {
                    continue;
                }
            }
            self.last_requested_at.insert(hex.clone(), now_secs);
            self.last_requested_order.push_back((hex.clone(), now_secs));
            to_fetch.push(hex);
            if to_fetch.len() >= PROFILE_FETCH_BATCH_SIZE {
                break;
            }
        }
        self.trim_last_requested(now_secs);
        to_fetch
    }

    /// Called when a `kind 0` REQ closes on EOSE while relays were disconnected:
    /// clears cooldown and enqueues unreceived pubkeys for retry on reconnect.
    pub fn record_offline_eose(&mut self, requested: &[String], received: &HashSet<String>) {
        for key in requested {
            let norm = key.to_ascii_lowercase();
            if !received.contains(&norm) {
                self.last_requested_at.remove(&norm);
                self.pending_retry_pubkeys.insert(norm);
            }
        }
    }

    /// Drains pending offline retries into 64-pubkey fetch batches once connectivity returns.
    pub fn drain_retry_batches(&mut self, now_secs: i64) -> Vec<Vec<String>> {
        if self.pending_retry_pubkeys.is_empty() {
            return Vec::new();
        }
        let mut retry_list: Vec<String> = self.pending_retry_pubkeys.drain().collect();
        bitchat_wire::compact_sort_unstable_by(&mut retry_list, String::cmp);
        let mut batches = Vec::new();
        for chunk in retry_list.chunks(PROFILE_FETCH_BATCH_SIZE) {
            let batch = self.plan_fetch_batch(chunk, now_secs);
            if !batch.is_empty() {
                batches.push(batch);
            }
        }
        batches
    }

    /// Ingests a verified `kind 0` event (strictly newest `created_at` wins, 500-entry FIFO cap).
    pub fn ingest_metadata_event(&mut self, event: &NostrEvent, now_secs: i64) -> bool {
        let Some(metadata) = parse_metadata_event(event) else {
            return false;
        };
        let pubkey = event.pubkey.to_ascii_lowercase();
        let is_new = if let Some(existing) = self.profiles.get(&pubkey) {
            if existing.created_at_secs >= event.created_at {
                return false;
            }
            false
        } else {
            true
        };
        self.profiles.insert(
            pubkey.clone(),
            CachedProfile {
                metadata,
                created_at_secs: event.created_at,
            },
        );
        if is_new {
            self.fetch_order.push_back(pubkey);
            while self.profiles.len() > PROFILE_CACHE_MAX_ENTRIES {
                let Some(evicted) = self.fetch_order.pop_front() else {
                    break;
                };
                if self.profiles.remove(&evicted).is_some() {
                    self.last_requested_at.remove(&evicted);
                }
            }
        }
        self.trim_last_requested(now_secs);
        true
    }

    pub fn reset_for_panic(&mut self) {
        self.profiles.clear();
        self.fetch_order.clear();
        self.last_requested_at.clear();
        self.last_requested_order.clear();
        self.pending_retry_pubkeys.clear();
    }

    fn trim_last_requested(&mut self, now_secs: i64) {
        let cap = PROFILE_CACHE_MAX_ENTRIES * 2;
        let cutoff = now_secs.saturating_sub(PROFILE_FETCH_COOLDOWN_SECS);
        // Drain superseded, expired, or over-capacity entries from the head on every call so
        // repeated refreshes cannot grow `last_requested_order` unboundedly.
        while let Some((pubkey, ts)) = self.last_requested_order.front() {
            let is_current = self.last_requested_at.get(pubkey) == Some(ts);
            if !is_current || *ts < cutoff || self.last_requested_at.len() > cap {
                let Some((pk, t)) = self.last_requested_order.pop_front() else {
                    break;
                };
                if self.last_requested_at.get(&pk) == Some(&t)
                    && (t < cutoff || self.last_requested_at.len() > cap)
                {
                    self.last_requested_at.remove(&pk);
                }
            } else {
                break;
            }
        }
        // Compact superseded interior entries if repeated refreshes of a small hot set occur
        // behind a single live head entry.
        if self.last_requested_order.len() > cap * 2 {
            self.last_requested_order
                .retain(|(pk, ts)| self.last_requested_at.get(pk) == Some(ts));
        }
    }
}

// ---------------------------------------------------------------------------
// Private Local-Only Follows Registry (`NostrFollowsRegistry`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FollowedAuthor {
    pub pubkey_hex: String,
    pub alias: Option<String>,
    pub followed_at_secs: i64,
    pub source_geohashes: Vec<String>,
    pub npub: Option<String>,
}

impl FollowedAuthor {
    pub fn new(
        pubkey_hex: String,
        alias: Option<String>,
        followed_at_secs: i64,
        source_geohashes: Vec<String>,
    ) -> Self {
        let npub = decode_hex_32(&pubkey_hex, NostrError::InvalidPublicKey)
            .ok()
            .and_then(|bytes| encode_npub(&bytes).ok());
        Self {
            pubkey_hex,
            alias,
            followed_at_secs,
            source_geohashes: normalize_source_geohashes(&source_geohashes),
            npub,
        }
    }

    pub fn add_source_geohash(&mut self, raw: Option<&str>) -> bool {
        let Some(norm) = normalize_single_geohash(raw) else {
            return false;
        };
        if self.source_geohashes.contains(&norm) {
            return false;
        }
        self.source_geohashes.insert(0, norm);
        self.source_geohashes.truncate(FOLLOWS_MAX_SOURCE_GEOHASHES);
        true
    }
}

fn normalize_single_geohash(raw: Option<&str>) -> Option<String> {
    let norm = raw?.trim().to_ascii_lowercase();
    is_valid_geohash(&norm).then_some(norm)
}

fn normalize_source_geohashes(raw: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for gh in raw {
        if let Some(norm) = normalize_single_geohash(Some(gh)) {
            if seen.insert(norm.clone()) {
                out.push(norm);
                if out.len() >= FOLLOWS_MAX_SOURCE_GEOHASHES {
                    break;
                }
            }
        }
    }
    out
}

/// External favorite/contact-route entry merged into the local follow graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedFollowContact {
    pub nostr_pubkey: String,
    pub nickname: Option<String>,
}

/// Private, local-only follow registry (never published as a public NIP-02 `kind 3` list).
#[derive(Debug, Default, Clone)]
pub struct NostrFollowsRegistry {
    explicit_follows: Vec<FollowedAuthor>,
    favorite_pubkeys: HashSet<String>,
    favorite_nicknames: HashMap<String, String>,
    all_followed_pubkeys: Vec<String>,
    followed_pubkeys_by_geohash: BTreeMap<String, Vec<String>>,
    alias_by_hex: HashMap<String, String>,
    explicit_set: HashSet<String>,
}

impl NostrFollowsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn explicit_follows(&self) -> &[FollowedAuthor] {
        &self.explicit_follows
    }

    pub fn all_followed_pubkeys(&self) -> &[String] {
        &self.all_followed_pubkeys
    }

    pub fn followed_pubkeys_by_geohash(&self) -> &BTreeMap<String, Vec<String>> {
        &self.followed_pubkeys_by_geohash
    }

    pub fn is_explicitly_following(&self, pubkey_hex: &str) -> bool {
        self.explicit_set.contains(&pubkey_hex.to_ascii_lowercase())
    }

    pub fn is_following(&self, pubkey_hex: &str) -> bool {
        let lower = pubkey_hex.to_ascii_lowercase();
        self.explicit_set.contains(&lower) || self.favorite_pubkeys.contains(&lower)
    }

    pub fn local_alias(&self, pubkey_hex: &str) -> Option<&str> {
        self.alias_by_hex
            .get(&pubkey_hex.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn follow(
        &mut self,
        pubkey_or_npub: &str,
        alias: Option<&str>,
        source_geohash: Option<&str>,
        now_secs: i64,
    ) -> bool {
        let Some(hex) = normalize_pubkey_hex(pubkey_or_npub) else {
            return false;
        };
        let clean_alias = alias
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if let Some(existing) = self
            .explicit_follows
            .iter_mut()
            .find(|e| e.pubkey_hex == hex)
        {
            if let Some(a) = clean_alias {
                existing.alias = Some(a);
            }
            existing.add_source_geohash(source_geohash);
            self.rebuild_indexes(None);
            return true;
        }
        if self.explicit_follows.len() >= FOLLOWS_MAX_EXPLICIT {
            return false;
        }
        let geohashes = normalize_single_geohash(source_geohash)
            .into_iter()
            .collect();
        self.explicit_follows.insert(
            0,
            FollowedAuthor::new(hex, clean_alias, now_secs, geohashes),
        );
        self.rebuild_indexes(None);
        true
    }

    pub fn unfollow(&mut self, pubkey_or_npub: &str) -> bool {
        let norm = normalize_pubkey_hex(pubkey_or_npub)
            .unwrap_or_else(|| pubkey_or_npub.trim().to_ascii_lowercase());
        let before = self.explicit_follows.len();
        self.explicit_follows.retain(|e| e.pubkey_hex != norm);
        if self.explicit_follows.len() != before {
            self.rebuild_indexes(None);
            true
        } else {
            false
        }
    }

    pub fn record_source_geohash(&mut self, geohash: &str, pubkey_or_npub: &str) -> bool {
        let Some(hex) = normalize_pubkey_hex(pubkey_or_npub) else {
            return false;
        };
        let Some(existing) = self
            .explicit_follows
            .iter_mut()
            .find(|e| e.pubkey_hex == hex)
        else {
            return false;
        };
        if existing.add_source_geohash(Some(geohash)) {
            self.rebuild_indexes(None);
            true
        } else {
            false
        }
    }

    /// Recomputes merged follow lists combining explicit follows + favorites/contact routes
    /// (prioritizing mutual favorites/routes so hitting the 250 explicit cap never drops friends).
    pub fn refresh_merged_follows(&mut self, contacts: &[MergedFollowContact]) {
        self.rebuild_indexes(Some(contacts));
    }

    pub fn clear_explicit_follows(&mut self, contacts: &[MergedFollowContact]) {
        self.explicit_follows.clear();
        self.rebuild_indexes(Some(contacts));
    }

    pub fn reset_for_panic(&mut self) {
        self.explicit_follows.clear();
        self.favorite_pubkeys.clear();
        self.favorite_nicknames.clear();
        self.all_followed_pubkeys.clear();
        self.followed_pubkeys_by_geohash.clear();
        self.alias_by_hex.clear();
        self.explicit_set.clear();
    }

    /// `contacts` replaces the merged favorites, an empty slice included; `None` keeps them.
    fn rebuild_indexes(&mut self, contacts: Option<&[MergedFollowContact]>) {
        self.explicit_set.clear();
        self.alias_by_hex.clear();
        self.followed_pubkeys_by_geohash.clear();

        let mut seen_by_gh: HashMap<String, HashSet<String>> = HashMap::new();
        for entry in &self.explicit_follows {
            self.explicit_set.insert(entry.pubkey_hex.clone());
            if let Some(alias) = entry
                .alias
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                self.alias_by_hex
                    .insert(entry.pubkey_hex.clone(), alias.to_string());
            }
            for gh in &entry.source_geohashes {
                if seen_by_gh
                    .entry(gh.clone())
                    .or_default()
                    .insert(entry.pubkey_hex.clone())
                {
                    self.followed_pubkeys_by_geohash
                        .entry(gh.clone())
                        .or_default()
                        .push(entry.pubkey_hex.clone());
                }
            }
        }

        if let Some(contacts) = contacts {
            self.favorite_pubkeys.clear();
            self.favorite_nicknames.clear();
            for contact in contacts {
                if let Some(hex) = normalize_pubkey_hex(&contact.nostr_pubkey) {
                    if let Some(nick) = contact
                        .nickname
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && *s != "Unknown")
                    {
                        self.favorite_nicknames
                            .entry(hex.clone())
                            .or_insert_with(|| nick.to_string());
                    }
                    self.favorite_pubkeys.insert(hex);
                }
            }
        }
        for (hex, nick) in &self.favorite_nicknames {
            self.alias_by_hex
                .entry(hex.clone())
                .or_insert_with(|| nick.clone());
        }

        let mut fav_sorted: Vec<String> = self.favorite_pubkeys.iter().cloned().collect();
        bitchat_wire::compact_sort_unstable_by(&mut fav_sorted, String::cmp);
        let mut seen = HashSet::new();
        let mut merged = Vec::new();
        for fav in fav_sorted {
            if seen.insert(fav.clone()) {
                merged.push(fav);
            }
        }
        for entry in &self.explicit_follows {
            if seen.insert(entry.pubkey_hex.clone()) {
                merged.push(entry.pubkey_hex.clone());
            }
        }
        let cap = FOLLOWS_MAX_EXPLICIT.max(self.favorite_pubkeys.len());
        merged.truncate(cap);
        self.all_followed_pubkeys = merged;
    }
}

// ---------------------------------------------------------------------------
// Merged Saved Places + Following Home Feed (`HomeFeedSession`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeFeedScope {
    All,
    SavedPlaces,
    Following,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeFeedItem {
    pub note: PlaceFeedPost,
    pub saved_place_geohash: Option<String>,
    pub is_from_followed_author: bool,
}

/// Deterministic relay subscription plan produced when Home Feed sources change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeFeedSubscriptionPlan {
    pub bookmarks: Vec<String>,
    pub default_relay_authors: Vec<String>,
    pub geo_follow_authors: BTreeMap<String, Vec<String>>,
}

/// Output of `HomeFeedSession::rebuild_items`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeFeedRebuildOutput {
    pub items: Vec<HomeFeedItem>,
    /// Newly discovered followed/own pubkeys needing `kind 0` lookup (chunked by 64).
    /// NEVER includes per-place `.placePersona` pubkeys (Tor privacy isolation).
    pub profile_fetch_batches: Vec<Vec<String>>,
}

/// Sans-I/O merged Home Feed aggregator matching iOS `HomeFeedManager.swift`.
#[derive(Debug, Default, Clone)]
pub struct HomeFeedSession {
    subscribed_bookmarks: Vec<String>,
    subscribed_follows: Vec<String>,
    subscribed_follows_by_geohash: BTreeMap<String, Vec<String>>,
    subscribed_own_public_hex: Option<String>,
    following_notes: Vec<PlaceFeedPost>,
    following_replies_by_root: HashMap<String, Vec<PlaceFeedPost>>,
    following_note_ids: HashSet<String>,
    deleted_following_ids: HashSet<String>,
    deleted_following_order: VecDeque<String>,
    requested_profile_pubkeys: HashSet<String>,
    items: Vec<HomeFeedItem>,
}

impl HomeFeedSession {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn items(&self) -> &[HomeFeedItem] {
        &self.items
    }

    pub fn following_replies_for(&self, root_id: &str) -> &[PlaceFeedPost] {
        self.following_replies_by_root
            .get(&root_id.to_ascii_lowercase())
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Updates saved places, private follows, per-place geo-follows, and optional own public
    /// handle, returning the normalized bounded subscription plan.
    pub fn update_sources(
        &mut self,
        bookmarks: &[String],
        followed_pubkeys: &[String],
        followed_by_geohash: &BTreeMap<String, Vec<String>>,
        own_public_hex: Option<&str>,
    ) -> HomeFeedSubscriptionPlan {
        let mut seen_bm = HashSet::new();
        let mut norm_bookmarks = Vec::new();
        for bm in bookmarks {
            let norm = bm.trim().to_ascii_lowercase();
            if is_valid_geohash(&norm) && seen_bm.insert(norm.clone()) {
                norm_bookmarks.push(norm);
                if norm_bookmarks.len() >= HOME_FEED_MAX_SUBSCRIBED_PLACES {
                    break;
                }
            }
        }

        let mut seen_fl = HashSet::new();
        let mut norm_follows = Vec::new();
        for raw in followed_pubkeys {
            if let Some(hex) = normalize_pubkey_hex(raw) {
                if seen_fl.insert(hex.clone()) {
                    norm_follows.push(hex);
                }
            }
        }
        let followed_set: HashSet<&str> = norm_follows.iter().map(String::as_str).collect();

        let mut norm_geo_follows: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (gh, raw_authors) in followed_by_geohash {
            if norm_geo_follows.len() >= HOME_FEED_MAX_SUBSCRIBED_FOLLOWED_PLACES {
                break;
            }
            let norm_gh = gh.trim().to_ascii_lowercase();
            if !is_valid_geohash(&norm_gh) {
                continue;
            }
            let mut seen_a = HashSet::new();
            let mut authors = Vec::new();
            for raw in raw_authors {
                if let Some(hex) = normalize_pubkey_hex(raw) {
                    if followed_set.contains(hex.as_str()) && seen_a.insert(hex.clone()) {
                        authors.push(hex);
                    }
                }
            }
            if !authors.is_empty() {
                norm_geo_follows.insert(norm_gh, authors);
            }
        }

        let norm_own = own_public_hex.and_then(normalize_pubkey_hex);
        let follows_changed = norm_follows != self.subscribed_follows
            || norm_geo_follows != self.subscribed_follows_by_geohash
            || norm_own != self.subscribed_own_public_hex;

        self.subscribed_bookmarks = norm_bookmarks.clone();
        self.subscribed_follows = norm_follows.clone();
        self.subscribed_follows_by_geohash = norm_geo_follows.clone();
        self.subscribed_own_public_hex = norm_own.clone();

        if follows_changed {
            self.following_notes.clear();
            self.following_replies_by_root.clear();
            self.following_note_ids.clear();
        }

        let mut default_relay_authors = norm_follows;
        if let Some(own) = norm_own {
            if !default_relay_authors.contains(&own) {
                default_relay_authors.push(own);
            }
        }

        HomeFeedSubscriptionPlan {
            bookmarks: norm_bookmarks,
            default_relay_authors,
            geo_follow_authors: norm_geo_follows,
        }
    }

    /// Ingests an inbound `kind 1` event from default-relay Following or geo-follow streams.
    pub fn ingest_following_event(&mut self, event: &NostrEvent, now_secs: i64) -> bool {
        let Some(note) = parse_public_text_note(event, now_secs) else {
            return false;
        };
        if self.following_note_ids.contains(&note.id)
            || self.deleted_following_ids.contains(&note.id)
        {
            return false;
        }
        self.following_note_ids.insert(note.id.clone());

        if let Some(root_id) = note.root_event_id.clone() {
            if !self.following_replies_by_root.contains_key(&root_id)
                && self.following_replies_by_root.len() >= HOME_FEED_MAX_FOLLOWING_REPLY_THREADS
            {
                let live_ids: HashSet<&str> =
                    self.following_notes.iter().map(|n| n.id.as_str()).collect();
                let evict_n = (self.following_replies_by_root.len() / 4).max(1);
                let orphans: Vec<String> = self
                    .following_replies_by_root
                    .keys()
                    .filter(|k| !live_ids.contains(k.as_str()))
                    .take(evict_n)
                    .cloned()
                    .collect();
                for k in orphans {
                    if let Some(evicted) = self.following_replies_by_root.remove(&k) {
                        for r in evicted {
                            self.following_note_ids.remove(&r.id);
                        }
                    }
                }
            }
            let thread = self.following_replies_by_root.entry(root_id).or_default();
            let pos =
                thread.partition_point(|existing| existing.created_at_secs <= note.created_at_secs);
            thread.insert(pos, note);
            if thread.len() > HOME_FEED_MAX_FOLLOWING_REPLIES_PER_THREAD {
                let overflow = thread.len() - HOME_FEED_MAX_FOLLOWING_REPLIES_PER_THREAD;
                for evicted in thread.drain(..overflow) {
                    self.following_note_ids.remove(&evicted.id);
                }
            }
        } else {
            let pos = self
                .following_notes
                .partition_point(|existing| existing.created_at_secs >= note.created_at_secs);
            self.following_notes.insert(pos, note);
            if self.following_notes.len() > HOME_FEED_MAX_FOLLOWING_NOTES {
                let overflow = self.following_notes.len() - HOME_FEED_MAX_FOLLOWING_NOTES;
                let drain_start = self.following_notes.len() - overflow;
                for evicted in self.following_notes.drain(drain_start..) {
                    self.following_note_ids.remove(&evicted.id);
                }
            }
        }
        true
    }

    pub fn mark_deleted(&mut self, event_id: &str) {
        let target = event_id.to_ascii_lowercase();
        if self.deleted_following_ids.insert(target.clone()) {
            self.deleted_following_order.push_back(target.clone());
            while self.deleted_following_ids.len() > HOME_FEED_MAX_DELETED_FOLLOWING_IDS {
                if let Some(oldest) = self.deleted_following_order.pop_front() {
                    self.deleted_following_ids.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        self.following_note_ids.remove(&target);
        if let Some(evicted_replies) = self.following_replies_by_root.remove(&target) {
            for r in evicted_replies {
                self.following_note_ids.remove(&r.id);
            }
        }
        self.following_notes.retain(|n| n.id != target);
        let mut empty_roots = Vec::new();
        for (root, replies) in &mut self.following_replies_by_root {
            replies.retain(|r| r.id != target);
            if replies.is_empty() {
                empty_roots.push(root.clone());
            }
        }
        for root in empty_roots {
            self.following_replies_by_root.remove(&root);
        }
    }

    pub fn prune_expired_following_notes(&mut self, now_secs: i64) -> usize {
        let mut removed = Vec::new();
        self.following_notes.retain(|n| {
            if n.expires_at_secs.is_some_and(|exp| exp <= now_secs) {
                removed.push(n.id.clone());
                false
            } else {
                true
            }
        });
        let mut empty_roots = Vec::new();
        for (root, replies) in &mut self.following_replies_by_root {
            replies.retain(|r| {
                if r.expires_at_secs.is_some_and(|exp| exp <= now_secs) {
                    removed.push(r.id.clone());
                    false
                } else {
                    true
                }
            });
            if replies.is_empty() {
                empty_roots.push(root.clone());
            }
        }
        for root in empty_roots {
            self.following_replies_by_root.remove(&root);
        }
        for id in &removed {
            self.following_note_ids.remove(id);
        }
        removed.len()
    }

    /// Merges Saved Places notes with Following notes, drops NIP-40 expired entries, enforces
    /// Tor-hygiene `kind 0` suppression for `.placePersona` authors, and sorts urgent-first ->
    /// newest-first -> id-asc.
    pub fn rebuild_items(
        &mut self,
        place_notes: &[(String, Vec<PlaceFeedPost>)],
        now_secs: i64,
    ) -> HomeFeedRebuildOutput {
        self.prune_expired_following_notes(now_secs);

        let followed_set: HashSet<&str> =
            self.subscribed_follows.iter().map(String::as_str).collect();
        let bookmark_set: HashSet<String> = self.subscribed_bookmarks.iter().cloned().collect();
        let own_hex = self.subscribed_own_public_hex.as_deref();

        let mut merged_by_id: HashMap<String, HomeFeedItem> = HashMap::new();
        let mut author_pubkeys: HashSet<String> = HashSet::new();

        // 1. Saved Places notes (NEVER request kind-0 for non-followed per-place personas)
        for (bookmark_gh, notes) in place_notes {
            let norm_bm = bookmark_gh.to_ascii_lowercase();
            for note in notes {
                if note.expires_at_secs.is_some_and(|exp| exp <= now_secs) {
                    continue;
                }
                let pk = note.pubkey.to_ascii_lowercase();
                let is_followed =
                    followed_set.contains(pk.as_str()) || own_hex == Some(pk.as_str());
                if is_followed {
                    author_pubkeys.insert(pk);
                }
                if let Some(existing) = merged_by_id.get_mut(&note.id) {
                    if existing.saved_place_geohash.is_none() {
                        existing.saved_place_geohash = Some(norm_bm.clone());
                    }
                    existing.is_from_followed_author |= is_followed;
                } else {
                    merged_by_id.insert(
                        note.id.clone(),
                        HomeFeedItem {
                            note: note.clone(),
                            saved_place_geohash: Some(norm_bm.clone()),
                            is_from_followed_author: is_followed,
                        },
                    );
                }
            }
        }

        // 2. Following notes (merge into existing Saved Place entry when same event ID)
        for note in &self.following_notes {
            author_pubkeys.insert(note.pubkey.to_ascii_lowercase());
            if let Some(existing) = merged_by_id.get_mut(&note.id) {
                existing.is_from_followed_author = true;
            } else {
                let matched_bm = (!note.geohash.is_empty() && bookmark_set.contains(&note.geohash))
                    .then(|| note.geohash.clone());
                merged_by_id.insert(
                    note.id.clone(),
                    HomeFeedItem {
                        note: note.clone(),
                        saved_place_geohash: matched_bm,
                        is_from_followed_author: true,
                    },
                );
            }
        }

        let mut new_authors: Vec<String> = author_pubkeys
            .into_iter()
            .filter(|pk| !self.requested_profile_pubkeys.contains(pk))
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut new_authors, String::cmp);

        let mut profile_fetch_batches = Vec::new();
        if !new_authors.is_empty() {
            if self.requested_profile_pubkeys.len() + new_authors.len()
                > HOME_FEED_MAX_REQUESTED_PROFILE_PUBKEYS
            {
                self.requested_profile_pubkeys.clear();
            }
            for chunk in new_authors.chunks(PROFILE_FETCH_BATCH_SIZE) {
                let batch = chunk.to_vec();
                for pk in &batch {
                    self.requested_profile_pubkeys.insert(pk.clone());
                }
                profile_fetch_batches.push(batch);
            }
        }

        let mut sorted: Vec<HomeFeedItem> = merged_by_id.into_values().collect();
        bitchat_wire::compact_sort_unstable_by(&mut sorted, |a, b| {
            b.note
                .is_urgent
                .cmp(&a.note.is_urgent)
                .then_with(|| b.note.created_at_secs.cmp(&a.note.created_at_secs))
                .then_with(|| a.note.id.cmp(&b.note.id))
        });
        self.items = sorted.clone();

        HomeFeedRebuildOutput {
            items: sorted,
            profile_fetch_batches,
        }
    }

    /// Filters and sorts current items by scope, PlaceFeedSort, PlaceFeedFilter, query, and blocklist.
    #[allow(clippy::too_many_arguments)]
    pub fn filtered_items(
        &self,
        scope: HomeFeedScope,
        sort: PlaceFeedSort,
        filter: PlaceFeedFilter,
        query: &str,
        extra_reply_counts: &HashMap<String, u32>,
        reaction_counts: &HashMap<String, u32>,
        trusted_pubkeys: &HashSet<String>,
        blocked_pubkeys: &[String],
    ) -> Vec<HomeFeedItem> {
        let scoped: Vec<&HomeFeedItem> = self
            .items
            .iter()
            .filter(|item| match scope {
                HomeFeedScope::All => true,
                HomeFeedScope::SavedPlaces => item.saved_place_geohash.is_some(),
                HomeFeedScope::Following => item.is_from_followed_author,
            })
            .collect();

        let lookup: HashMap<&str, &HomeFeedItem> =
            scoped.iter().map(|i| (i.note.id.as_str(), *i)).collect();
        let summaries: Vec<PlaceFeedPostSummary> = scoped
            .iter()
            .map(|item| {
                let following_replies = self
                    .following_replies_by_root
                    .get(&item.note.id)
                    .map_or(0, Vec::len) as u32;
                let replies = extra_reply_counts
                    .get(&item.note.id)
                    .copied()
                    .unwrap_or(0)
                    .max(following_replies);
                let reactions = reaction_counts.get(&item.note.id).copied().unwrap_or(0);
                PlaceFeedPostSummary {
                    id: item.note.id.clone(),
                    pubkey: item.note.pubkey.clone(),
                    content: item.note.content.clone(),
                    created_at_secs: item.note.created_at_secs,
                    nickname: item.note.nickname.clone(),
                    is_urgent: item.note.is_urgent,
                    pow_difficulty: item.note.pow_difficulty,
                    is_teleported: item.note.is_teleported,
                    reply_count: replies,
                    reaction_count: reactions,
                    is_trusted: trusted_pubkeys.contains(&item.note.pubkey),
                }
            })
            .collect();

        organize_place_feed_posts(&summaries, sort, filter, query, blocked_pubkeys)
            .into_iter()
            .filter_map(|id| lookup.get(id.as_str()).map(|item| (*item).clone()))
            .collect()
    }

    pub fn reset_for_panic(&mut self) {
        self.subscribed_bookmarks.clear();
        self.subscribed_follows.clear();
        self.subscribed_follows_by_geohash.clear();
        self.subscribed_own_public_hex = None;
        self.following_notes.clear();
        self.following_replies_by_root.clear();
        self.following_note_ids.clear();
        self.deleted_following_ids.clear();
        self.deleted_following_order.clear();
        self.requested_profile_pubkeys.clear();
        self.items.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_keypair;

    #[test]
    fn metadata_event_sanitizes_omits_avatars_and_cache_enforces_newest_and_cooldown() {
        let kp = generate_keypair().unwrap();
        let meta = ProfileMetadata {
            name: Some("  alice\x00\n ".into()),
            display_name: Some("Alice".into()),
            about: Some("Line1\nLine2".into()),
            nip05: Some("alice@example.com".into()),
        };
        let ev = create_metadata_event(&meta, &kp.private_key_hex, 1_000).unwrap();
        assert_eq!(ev.kind, 0);
        assert!(ev.verify_signature());
        assert!(!ev.content.contains("picture"));

        let parsed = parse_metadata_event(&ev).unwrap();
        assert_eq!(parsed.name.as_deref(), Some("alice"));
        assert_eq!(parsed.about.as_deref(), Some("Line1\nLine2"));

        let mut cache = NostrProfileCache::new();
        assert!(cache.ingest_metadata_event(&ev, 1_000));
        // Older or equal timestamp ignored
        assert!(!cache.ingest_metadata_event(&ev, 1_001));
        assert_eq!(
            cache.display_name(&kp.public_key_hex, Some("fallback")),
            "Alice"
        );

        // Cooldown prevents re-fetching within 10 min
        let b1 = cache.plan_fetch_batch(std::slice::from_ref(&kp.public_key_hex), 2_000);
        assert_eq!(b1.len(), 1);
        assert!(cache
            .plan_fetch_batch(std::slice::from_ref(&kp.public_key_hex), 2_100)
            .is_empty());
        // Offline EOSE clears cooldown and queues retry
        cache.record_offline_eose(&b1, &HashSet::new());
        let retries = cache.drain_retry_batches(2_105);
        assert_eq!(retries, vec![vec![kp.public_key_hex.clone()]]);
    }

    #[test]
    fn follows_registry_merges_favorites_and_home_feed_suppresses_place_persona_kind0() {
        let alice = generate_keypair().unwrap();
        let stranger = generate_keypair().unwrap();
        let mut follows = NostrFollowsRegistry::new();
        assert!(follows.follow(&alice.public_key_hex, Some("Alice"), Some("u4pruyd"), 100));
        assert!(follows.is_following(&alice.public_key_hex));
        assert_eq!(
            follows.followed_pubkeys_by_geohash().get("u4pruyd"),
            Some(&vec![alice.public_key_hex.clone()])
        );

        let mut feed = HomeFeedSession::new();
        let plan = feed.update_sources(
            &["u4pruyd".to_string()],
            follows.all_followed_pubkeys(),
            follows.followed_pubkeys_by_geohash(),
            None,
        );
        assert_eq!(plan.bookmarks, vec!["u4pruyd"]);

        let note_ev = create_public_text_note(
            "Hello world",
            &alice.private_key_hex,
            Some("Alice"),
            Some(2_000),
            None,
            &[],
            1_000,
        )
        .unwrap();
        assert!(feed.ingest_following_event(&note_ev, 1_010));

        // Saved place has a stranger `.placePersona` post: must NOT trigger kind-0 lookup!
        let place_post = PlaceFeedPost {
            id: "11".repeat(32),
            pubkey: stranger.public_key_hex.clone(),
            content: "Local place note".into(),
            created_at_secs: 1_005,
            nickname: Some("anon".into()),
            geohash: "u4pruyd".into(),
            expires_at_secs: None,
            is_urgent: false,
            root_event_id: None,
            reply_to_event_id: None,
            pow_difficulty: 0,
            is_teleported: false,
            attachments: vec![],
        };
        let out = feed.rebuild_items(&[("u4pruyd".into(), vec![place_post])], 1_020);
        assert_eq!(out.items.len(), 2);
        // Only Alice (followed) is in profile_fetch_batches, NEVER stranger!
        assert_eq!(
            out.profile_fetch_batches,
            vec![vec![alice.public_key_hex.clone()]]
        );
    }

    #[test]
    fn removed_favorites_stop_being_followed_and_edits_keep_favorite_names() {
        let fav = generate_keypair().unwrap().public_key_hex.clone();
        let other = generate_keypair().unwrap().public_key_hex.clone();
        let contact = MergedFollowContact {
            nostr_pubkey: fav.clone(),
            nickname: Some("Fay".into()),
        };
        let mut follows = NostrFollowsRegistry::new();
        follows.refresh_merged_follows(&[contact]);
        assert!(follows.follow(&other, None, None, 1));
        assert!(follows.is_following(&fav));
        assert_eq!(follows.local_alias(&fav), Some("Fay"));

        follows.refresh_merged_follows(&[]);
        assert!(!follows.is_following(&fav));
        assert_eq!(follows.local_alias(&fav), None);
        assert_eq!(follows.all_followed_pubkeys(), [other]);
    }
}
