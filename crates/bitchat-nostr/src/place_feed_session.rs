//! Sans-I/O Place Feed / Location Notes session engine shared across `bitchat-android` and `bitchat-ios`.
//!
//! Owns all deterministic in-memory state transitions:
//! - Cell + neighbor expansion & session reuse rules
//! - Sorted top-level posts (`500` cap) & sorted reply threads (`200`/thread, `500` orphan sweep)
//! - Reaction aggregation, multi-backing-event flood-safe eviction (`2_000` events / `1_000` targets)
//! - NIP-09 deletion reconciliation & pending deletion tombstones (`PlaceFeedDeletionTracker`)
//! - NIP-40 expiry pruning (`expires_at <= now_secs`, retaining dedup tombstones against replay)
//! - Missing-target backfill budgeting (`100`/batch, `300`/session) & `#e` deletion watch selection (`250`)
//! - Gateway cached-root forwarding (`500` cached roots, 15m/24h windows)
//! - Optimistic local echoes, reaction toggle planning, and own-post engagement notifications (`600s` window)

use std::collections::{HashMap, HashSet, VecDeque};

use crate::event::{EventKind, NostrEvent};
use crate::geohash::{is_valid_geohash, neighbors as geohash_neighbors};
use crate::place_feed::{
    is_valid_hex_identifier, normalize_reaction_content, parse_expiration_epoch_secs,
    parse_place_feed_deletion, parse_place_feed_text_note, parse_reaction_target,
    parse_thread_reference, sanitize_place_feed_nickname, validated_pow_difficulty,
    PlaceFeedDeletionTracker, PlaceFeedMediaAttachment, PlaceFeedThreadReference,
    PLACE_FEED_MAX_ATTACHMENTS_PER_NOTE,
};

pub const PLACE_FEED_GEO_RELAY_COUNT: usize = 5;
pub const PLACE_FEED_MAX_POW_DIFFICULTY: u32 = 20;
pub const PLACE_FEED_MAX_POSTS_IN_MEMORY: usize = 500;
pub const PLACE_FEED_MAX_REPLIES_PER_THREAD: usize = 200;
pub const PLACE_FEED_MAX_TRACKED_REPLY_THREADS: usize = 500;
pub const PLACE_FEED_REPLY_ORPHAN_SWEEP_STEP: usize = 125;
pub const PLACE_FEED_MAX_TRACKED_REACTION_TARGETS: usize = 1_000;
pub const PLACE_FEED_REACTION_ORPHAN_SWEEP_STEP: usize = 250;
pub const PLACE_FEED_MAX_TRACKED_REACTION_EVENTS: usize = 2_000;
pub const PLACE_FEED_NOTES_BACKLOG_LIMIT: usize = 200;
pub const PLACE_FEED_ENGAGEMENT_BACKLOG_LIMIT: usize = 500;
pub const PLACE_FEED_MAX_MISSING_TARGET_FETCH: usize = 100;
pub const PLACE_FEED_MAX_MISSING_TARGETS_PER_SESSION: usize = 300;
pub const PLACE_FEED_MAX_DELETION_WATCH_NOTES: usize = 200;
pub const PLACE_FEED_MAX_DELETION_WATCH_IDS: usize = 250;
pub const PLACE_FEED_MAX_REACTION_ID_RETRIES: u32 = 8;
pub const PLACE_FEED_GATEWAY_BACKFILL_WINDOW_SECS: i64 = 900;
pub const PLACE_FEED_GATEWAY_CACHED_ROOT_MAX_AGE_SECS: i64 = 86_400;
pub const PLACE_FEED_LIVE_ENGAGEMENT_NOTIFY_WINDOW_SECS: i64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceFeedSessionState {
    Idle,
    NoRelays,
    Connecting,
    Loading,
    Ready,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceFeedPost {
    pub id: String,
    pub pubkey: String,
    pub content: String,
    pub created_at_secs: i64,
    pub nickname: Option<String>,
    pub geohash: String,
    pub expires_at_secs: Option<i64>,
    pub is_urgent: bool,
    pub root_event_id: Option<String>,
    pub reply_to_event_id: Option<String>,
    pub pow_difficulty: u32,
    pub is_teleported: bool,
    pub attachments: Vec<PlaceFeedMediaAttachment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceFeedAggregatedReaction {
    pub emoji: String,
    pub count: u32,
    pub includes_own: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceFeedEngagementNotification {
    pub place_label: String,
    pub sender_nickname: String,
    pub body: String,
    pub is_reaction: bool,
    pub reaction_text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceFeedGatewayForward {
    pub event: NostrEvent,
    pub geohash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceFeedIngestOutcome {
    pub accepted: bool,
    pub matched_geohash: Option<String>,
    pub timeline_changed: bool,
    pub needs_expiry_timer: bool,
    pub engagement_notification: Option<PlaceFeedEngagementNotification>,
    pub gateway_forwards: Vec<PlaceFeedGatewayForward>,
    pub schedule_live_missing_target_sweep: bool,
    pub schedule_deletion_watch: bool,
}

impl PlaceFeedIngestOutcome {
    fn rejected() -> Self {
        Self {
            accepted: false,
            matched_geohash: None,
            timeline_changed: false,
            needs_expiry_timer: false,
            engagement_notification: None,
            gateway_forwards: Vec::new(),
            schedule_live_missing_target_sweep: false,
            schedule_deletion_watch: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaceFeedReactionToggleAction {
    Add {
        target_id: String,
        emoji: String,
        target_geohash: String,
    },
    Remove {
        target_id: String,
        emoji: String,
        target_geohash: String,
        actor_pubkey: String,
        actor_cell: Option<String>,
        is_public_identity: bool,
        reaction_event_ids: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceFeedTimelineSnapshot {
    pub state: PlaceFeedSessionState,
    pub initial_load_complete: bool,
    pub target_geohash: Option<String>,
    pub location_name: Option<String>,
    pub subscribed_geohashes: Vec<String>,
    pub posts: Vec<PlaceFeedPost>,
    pub replies_by_root_id: HashMap<String, Vec<PlaceFeedPost>>,
    pub reactions_by_post_id: HashMap<String, Vec<PlaceFeedAggregatedReaction>>,
    pub has_any_expiring_post: bool,
}

#[derive(Debug, Clone)]
struct CachedRootEvent {
    event: NostrEvent,
    geohash: String,
    expires_at_secs: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ReactionMeta {
    target_id: String,
    emoji: String,
    actor_pubkey: String,
}

/// Deterministic reaction target key `"{target_id}\0{emoji}"` matching Android & iOS.
pub fn place_feed_reaction_target_key(target_id: &str, emoji: &str) -> String {
    format!("{target_id}\0{emoji}")
}

/// Compute center + optional 8 neighbor cells in canonical center-first deduplicated order.
pub fn place_feed_compute_cells(center: &str, include_neighbors: bool) -> Vec<String> {
    let norm = center.trim().to_ascii_lowercase();
    if !is_valid_geohash(&norm) {
        return Vec::new();
    }
    if !include_neighbors {
        return vec![norm];
    }
    let mut out = vec![norm.clone()];
    for n in geohash_neighbors(&norm) {
        let lower = n.to_ascii_lowercase();
        if !out.contains(&lower) {
            out.push(lower);
        }
    }
    out
}

/// Stateful Sans-I/O Place Feed session engine.
#[derive(Debug, Clone)]
pub struct PlaceFeedSession {
    state: PlaceFeedSessionState,
    initial_load_complete: bool,
    session_generation: u64,
    target_geohash: Option<String>,
    location_name: Option<String>,
    is_live_derived: bool,
    subscribed_geohashes: Vec<String>,
    valid_geohashes: HashSet<String>,

    own_place_pubkey: Option<String>,
    own_cell_pubkeys: HashMap<String, String>,
    own_public_pubkey: Option<String>,

    posts: Vec<PlaceFeedPost>,
    replies_by_root_id: HashMap<String, Vec<PlaceFeedPost>>,
    reactions_by_post_id: HashMap<String, Vec<PlaceFeedAggregatedReaction>>,

    note_ids: HashSet<String>,
    live_root_ids: HashSet<String>,
    live_note_ids: HashSet<String>,

    // Bounded FIFO cache of top-level root events (max PLACE_FEED_MAX_POSTS_IN_MEMORY)
    cached_root_order: VecDeque<String>,
    cached_root_events: HashMap<String, CachedRootEvent>,
    forwarded_gateway_root_ids: HashSet<String>,

    // Reaction state & insertion-ordered backing event metadata
    reaction_event_ids: HashSet<String>,
    reaction_actors_by_target: HashMap<String, HashMap<String, HashSet<String>>>,
    reaction_emoji_order_by_target: HashMap<String, Vec<String>>,
    /// Keyed by `(target_id, emoji, actor_pubkey)` so per-cell personas and persistent public
    /// identities never cross-reference each other's reaction event IDs in NIP-09 deletions.
    own_reaction_event_ids: HashMap<(String, String, String), String>,
    reaction_meta_order: VecDeque<String>,
    reaction_meta_by_event_id: HashMap<String, ReactionMeta>,

    deletion_tracker: PlaceFeedDeletionTracker,

    next_reply_orphan_sweep_at: usize,
    next_reaction_orphan_sweep_at: usize,

    // Missing-target fetch & #e deletion watch bookkeeping
    missing_targets_requested: HashSet<String>,
    missing_target_fetches: HashMap<String, HashSet<String>>,
    live_missing_target_sub_ids: HashSet<String>,
    deletion_watch_ids: HashSet<String>,
}

impl Default for PlaceFeedSession {
    fn default() -> Self {
        Self::new()
    }
}

/// Forwarded-root markers kept before those without a cached root are dropped.
const MAX_FORWARDED_GATEWAY_ROOTS: usize = 4_096;

impl PlaceFeedSession {
    pub fn new() -> Self {
        Self {
            state: PlaceFeedSessionState::Idle,
            initial_load_complete: false,
            session_generation: 0,
            target_geohash: None,
            location_name: None,
            is_live_derived: false,
            subscribed_geohashes: Vec::new(),
            valid_geohashes: HashSet::new(),
            own_place_pubkey: None,
            own_cell_pubkeys: HashMap::new(),
            own_public_pubkey: None,
            posts: Vec::new(),
            replies_by_root_id: HashMap::new(),
            reactions_by_post_id: HashMap::new(),
            note_ids: HashSet::new(),
            live_root_ids: HashSet::new(),
            live_note_ids: HashSet::new(),
            cached_root_order: VecDeque::new(),
            cached_root_events: HashMap::new(),
            forwarded_gateway_root_ids: HashSet::new(),
            reaction_event_ids: HashSet::new(),
            reaction_actors_by_target: HashMap::new(),
            reaction_emoji_order_by_target: HashMap::new(),
            own_reaction_event_ids: HashMap::new(),
            reaction_meta_order: VecDeque::new(),
            reaction_meta_by_event_id: HashMap::new(),
            deletion_tracker: PlaceFeedDeletionTracker::new(),
            next_reply_orphan_sweep_at: PLACE_FEED_MAX_TRACKED_REPLY_THREADS,
            next_reaction_orphan_sweep_at: PLACE_FEED_MAX_TRACKED_REACTION_TARGETS,
            missing_targets_requested: HashSet::new(),
            missing_target_fetches: HashMap::new(),
            live_missing_target_sub_ids: HashSet::new(),
            deletion_watch_ids: HashSet::new(),
        }
    }

    pub fn session_generation(&self) -> u64 {
        self.session_generation
    }

    pub fn state(&self) -> PlaceFeedSessionState {
        self.state
    }

    pub fn set_state(&mut self, state: PlaceFeedSessionState) {
        self.state = state;
    }

    pub fn initial_load_complete(&self) -> bool {
        self.initial_load_complete
    }

    pub fn target_geohash(&self) -> Option<&str> {
        self.target_geohash.as_deref()
    }

    pub fn subscribed_geohashes(&self) -> &[String] {
        &self.subscribed_geohashes
    }

    pub fn is_deleted(&self, event_id: &str) -> bool {
        self.deletion_tracker.is_deleted(event_id)
    }

    pub fn posts(&self) -> &[PlaceFeedPost] {
        &self.posts
    }

    pub fn replies_for_root(&self, root_id: &str) -> &[PlaceFeedPost] {
        self.replies_by_root_id
            .get(&root_id.to_ascii_lowercase())
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn reactions_for_post(&self, post_id: &str) -> &[PlaceFeedAggregatedReaction] {
        self.reactions_by_post_id
            .get(&post_id.to_ascii_lowercase())
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn is_own_pubkey(&self, pubkey_hex: &str) -> bool {
        let lower = pubkey_hex.to_ascii_lowercase();
        self.own_place_pubkey.as_deref() == Some(lower.as_str())
            || self.own_public_pubkey.as_deref() == Some(lower.as_str())
            || self.own_cell_pubkeys.contains_key(&lower)
    }

    pub fn has_any_expiring_post(&self) -> bool {
        self.posts.iter().any(|p| p.expires_at_secs.is_some())
            || self
                .replies_by_root_id
                .values()
                .any(|list| list.iter().any(|r| r.expires_at_secs.is_some()))
    }

    /// Opens a place target, returning `true` if a new subscription/refresh is required
    /// (`false` when the exact same target & cell set can be reused).
    pub fn open_place(
        &mut self,
        geohash: &str,
        location_name: Option<String>,
        is_live_derived: bool,
        include_neighbors: bool,
        has_active_subscription: bool,
    ) -> Result<bool, &'static str> {
        let normalized = geohash.trim().to_ascii_lowercase();
        if !is_valid_geohash(&normalized) {
            return Err("invalid geohash");
        }
        let desired_cells = place_feed_compute_cells(&normalized, include_neighbors);
        let same_target = self.target_geohash.as_deref() == Some(normalized.as_str())
            && self.is_live_derived == is_live_derived
            && self.subscribed_geohashes == desired_cells
            && has_active_subscription;
        self.location_name = location_name;
        if same_target {
            return Ok(false);
        }
        if self.target_geohash.as_deref() != Some(normalized.as_str()) {
            self.session_generation = self.session_generation.wrapping_add(1);
            self.own_place_pubkey = None;
            self.own_cell_pubkeys.clear();
        }
        self.target_geohash = Some(normalized);
        self.is_live_derived = is_live_derived;
        self.prepare_refresh(include_neighbors, false);
        Ok(true)
    }

    /// Prepares state for a refresh. Preserves timeline data only when `preserve_timeline == true`
    /// and the expanded cell set matches the currently subscribed cells.
    pub fn prepare_refresh(
        &mut self,
        include_neighbors: bool,
        preserve_timeline: bool,
    ) -> Vec<String> {
        let Some(center) = self.target_geohash.clone() else {
            return Vec::new();
        };
        let desired_cells = place_feed_compute_cells(&center, include_neighbors);
        let keep_timeline = preserve_timeline && desired_cells == self.subscribed_geohashes;
        if !keep_timeline {
            self.clear_timeline_data();
        }
        self.subscribed_geohashes = desired_cells.clone();
        self.valid_geohashes = desired_cells.iter().cloned().collect();
        self.initial_load_complete = false;
        self.missing_targets_requested.clear();
        self.missing_target_fetches.clear();
        self.live_missing_target_sub_ids.clear();
        self.deletion_watch_ids.clear();
        desired_cells
    }

    /// Records derived per-cell persona pubkeys (ordered center-first) and optional public pubkey,
    /// backfilling `own_reaction_event_ids` for stored reactions that arrived before keys resolved.
    pub fn set_own_identities(
        &mut self,
        center_geohash: &str,
        cell_pubkeys: &[(String, String)],
        public_pubkey: Option<&str>,
    ) {
        let norm_center = center_geohash.trim().to_ascii_lowercase();
        if self.target_geohash.as_deref() != Some(norm_center.as_str()) {
            return;
        }
        self.own_cell_pubkeys.clear();
        let mut center_pub: Option<String> = None;
        for (pubkey, cell) in cell_pubkeys {
            let pk_low = pubkey.trim().to_ascii_lowercase();
            let cell_low = cell.trim().to_ascii_lowercase();
            if pk_low.is_empty() || cell_low.is_empty() {
                continue;
            }
            if center_pub.is_none() && cell_low == norm_center {
                center_pub = Some(pk_low.clone());
            }
            self.own_cell_pubkeys.entry(pk_low).or_insert(cell_low);
        }
        self.own_place_pubkey = center_pub;
        self.own_public_pubkey = public_pubkey
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty());

        self.own_reaction_event_ids.clear();
        for event_id in &self.reaction_meta_order {
            if let Some(meta) = self.reaction_meta_by_event_id.get(event_id) {
                if self.is_own_pubkey(&meta.actor_pubkey) {
                    let key = (
                        meta.target_id.clone(),
                        meta.emoji.clone(),
                        meta.actor_pubkey.clone(),
                    );
                    self.own_reaction_event_ids
                        .entry(key)
                        .or_insert_with(|| event_id.clone());
                }
            }
        }
        self.rebuild_all_aggregated_reactions();
    }

    /// Registers a single cell persona discovered lazily during publish/react.
    pub fn remember_own_cell_pubkey(&mut self, pubkey_hex: &str, cell: &str) {
        let pk_low = pubkey_hex.trim().to_ascii_lowercase();
        let cell_low = cell.trim().to_ascii_lowercase();
        if pk_low.is_empty() || cell_low.is_empty() {
            return;
        }
        self.own_cell_pubkeys
            .insert(pk_low.clone(), cell_low.clone());
        if self.target_geohash.as_deref() == Some(cell_low.as_str()) {
            self.own_place_pubkey = Some(pk_low);
        }
    }

    /// Processes EOSE (or initial load fallback timeout) for the primary notes subscription.
    pub fn on_primary_eose(&mut self, any_relay_connected: bool) -> PlaceFeedSessionState {
        self.initial_load_complete = true;
        if self.state == PlaceFeedSessionState::NoRelays {
            return self.state;
        }
        if self.posts.is_empty() && !any_relay_connected {
            self.state = PlaceFeedSessionState::Connecting;
        } else if self.state != PlaceFeedSessionState::Ready {
            self.state = PlaceFeedSessionState::Ready;
        }
        self.state
    }

    /// Ingests an already-Schnorr-verified event (kind 1, 5, or 7) into the session.
    ///
    /// - `from_relay`: `true` for relay-delivered events; `false` for mesh-gateway-injected events.
    /// - `allow_historical_gateway_forward`: `true` when arrived on a live missing-target fetch.
    /// - `is_sender_blocked`: `true` if `event.pubkey` is blocked by the user.
    pub fn ingest_verified_event(
        &mut self,
        event: &NostrEvent,
        from_relay: bool,
        allow_historical_gateway_forward: bool,
        is_sender_blocked: bool,
        now_secs: i64,
    ) -> PlaceFeedIngestOutcome {
        if is_sender_blocked {
            return PlaceFeedIngestOutcome::rejected();
        }
        if !from_relay && self.first_valid_geohash_tag(&event.tags).is_none() {
            return PlaceFeedIngestOutcome::rejected();
        }

        let kind = event.kind;
        if kind == EventKind::TextNote.as_u32() {
            self.ingest_text_note(
                event,
                from_relay,
                allow_historical_gateway_forward,
                now_secs,
            )
        } else if kind == EventKind::Reaction.as_u32() {
            self.ingest_reaction(
                event,
                from_relay,
                allow_historical_gateway_forward,
                now_secs,
            )
        } else if kind == EventKind::Deletion.as_u32() {
            self.ingest_deletion(
                event,
                from_relay,
                allow_historical_gateway_forward,
                now_secs,
            )
        } else {
            PlaceFeedIngestOutcome::rejected()
        }
    }

    fn ingest_text_note(
        &mut self,
        event: &NostrEvent,
        from_relay: bool,
        allow_historical_gateway_forward: bool,
        now_secs: i64,
    ) -> PlaceFeedIngestOutcome {
        let id = event.id.trim().to_ascii_lowercase();
        let author = event.pubkey.trim().to_ascii_lowercase();
        if self.note_ids.contains(&id) || self.deletion_tracker.consume_if_deleted(&id, &author) {
            return PlaceFeedIngestOutcome::rejected();
        }
        let Some(parsed) = parse_place_feed_text_note(event, &self.subscribed_geohashes, now_secs)
        else {
            return PlaceFeedIngestOutcome::rejected();
        };

        self.record_note_id(&parsed.id);
        let post = PlaceFeedPost {
            id: parsed.id.clone(),
            pubkey: parsed.pubkey.clone(),
            content: parsed.content.clone(),
            created_at_secs: parsed.created_at_secs,
            nickname: parsed.nickname.clone(),
            geohash: parsed.geohash.clone(),
            expires_at_secs: parsed.expires_at_secs,
            is_urgent: false, // Untrusted inbound t:urgent tags are never honored.
            root_event_id: parsed.root_event_id.clone(),
            reply_to_event_id: parsed.reply_to_event_id.clone(),
            pow_difficulty: parsed.pow_difficulty,
            is_teleported: parsed.is_teleported,
            attachments: parsed.attachments.clone(),
        };

        let mut notification = None;
        let is_reply = post.root_event_id.is_some();
        if let Some(ref root_id) = post.root_event_id {
            self.insert_reply_sorted(post.clone(), root_id);
            notification = self.maybe_notify_reply_on_own_post(&post, event.created_at, now_secs);
        } else {
            self.put_cached_root(
                post.id.clone(),
                CachedRootEvent {
                    event: event.clone(),
                    geohash: post.geohash.clone(),
                    expires_at_secs: post.expires_at_secs,
                },
            );
            self.insert_post_sorted(post.clone());
            self.enforce_memory_cap();
        }

        if self.state != PlaceFeedSessionState::Ready {
            self.state = PlaceFeedSessionState::Ready;
        }

        let gateway_forwards = self.collect_relay_gateway_forwards(
            event,
            &post.geohash,
            from_relay,
            allow_historical_gateway_forward,
            now_secs,
        );

        PlaceFeedIngestOutcome {
            accepted: true,
            matched_geohash: Some(post.geohash),
            timeline_changed: true,
            needs_expiry_timer: post.expires_at_secs.is_some(),
            engagement_notification: notification,
            gateway_forwards,
            schedule_live_missing_target_sweep: self.initial_load_complete && is_reply,
            schedule_deletion_watch: self.initial_load_complete,
        }
    }

    fn ingest_reaction(
        &mut self,
        event: &NostrEvent,
        from_relay: bool,
        allow_historical_gateway_forward: bool,
        now_secs: i64,
    ) -> PlaceFeedIngestOutcome {
        let event_id = event.id.trim().to_ascii_lowercase();
        let author = event.pubkey.trim().to_ascii_lowercase();
        if self.reaction_event_ids.contains(&event_id)
            || self.deletion_tracker.consume_if_deleted(&event_id, &author)
        {
            return PlaceFeedIngestOutcome::rejected();
        }
        let Some(matched_cell) = self.first_valid_geohash_tag(&event.tags) else {
            return PlaceFeedIngestOutcome::rejected();
        };
        let Some(parsed) = parse_reaction_target(event) else {
            return PlaceFeedIngestOutcome::rejected();
        };

        self.record_reaction_event_id(&event_id);
        let added_new_actor =
            self.apply_reaction(&parsed.target_event_id, &parsed.emoji, &author, &event_id);
        let notification = if added_new_actor {
            self.maybe_notify_reaction_on_own_post(
                event,
                &parsed.target_event_id,
                &parsed.emoji,
                &author,
                &matched_cell,
                now_secs,
            )
        } else {
            None
        };

        let gateway_forwards = self.collect_relay_gateway_forwards(
            event,
            &matched_cell,
            from_relay,
            allow_historical_gateway_forward,
            now_secs,
        );

        PlaceFeedIngestOutcome {
            accepted: true,
            matched_geohash: Some(matched_cell),
            timeline_changed: added_new_actor,
            needs_expiry_timer: false,
            engagement_notification: notification,
            gateway_forwards,
            schedule_live_missing_target_sweep: self.initial_load_complete,
            schedule_deletion_watch: self.initial_load_complete,
        }
    }

    fn ingest_deletion(
        &mut self,
        event: &NostrEvent,
        from_relay: bool,
        allow_historical_gateway_forward: bool,
        now_secs: i64,
    ) -> PlaceFeedIngestOutcome {
        let Some(parsed) = parse_place_feed_deletion(event, &self.subscribed_geohashes) else {
            return PlaceFeedIngestOutcome::rejected();
        };

        let mut accepted_any = false;
        let mut timeline_changed = false;

        for target_id in &parsed.target_ids {
            if let Some(meta) = self.reaction_meta_by_event_id.get(target_id).cloned() {
                if !meta
                    .actor_pubkey
                    .eq_ignore_ascii_case(&parsed.deleter_pubkey)
                {
                    continue;
                }
                accepted_any = true;
                self.deletion_tracker.record_deleted(target_id);
                self.remove_reaction_meta_entry(target_id);

                let other_backing = self
                    .reaction_meta_by_event_id
                    .iter()
                    .find(|(_, other)| {
                        other.target_id == meta.target_id
                            && other.emoji == meta.emoji
                            && other.actor_pubkey == meta.actor_pubkey
                    })
                    .map(|(k, _)| k.clone());

                let key = (
                    meta.target_id.clone(),
                    meta.emoji.clone(),
                    meta.actor_pubkey.clone(),
                );
                if other_backing.is_none()
                    && self.remove_reaction(&meta.target_id, &meta.emoji, &meta.actor_pubkey)
                {
                    timeline_changed = true;
                }
                if self.own_reaction_event_ids.get(&key).map(String::as_str) == Some(target_id) {
                    if let Some(replacement) = other_backing {
                        self.own_reaction_event_ids.insert(key, replacement);
                    } else {
                        self.own_reaction_event_ids.remove(&key);
                    }
                }
                continue;
            }

            if let Some(existing_post) = self.posts.iter().find(|p| p.id == *target_id) {
                if existing_post
                    .pubkey
                    .eq_ignore_ascii_case(&parsed.deleter_pubkey)
                {
                    accepted_any = true;
                    self.deletion_tracker.record_deleted(target_id);
                    if self.remove_post_or_reply_locally(target_id) {
                        timeline_changed = true;
                    }
                }
                continue;
            }

            let mut matched_reply = false;
            let mut reply_author_matches = false;
            for thread in self.replies_by_root_id.values() {
                if let Some(reply) = thread.iter().find(|r| r.id == *target_id) {
                    matched_reply = true;
                    reply_author_matches =
                        reply.pubkey.eq_ignore_ascii_case(&parsed.deleter_pubkey);
                    break;
                }
            }
            if matched_reply {
                if reply_author_matches {
                    accepted_any = true;
                    self.deletion_tracker.record_deleted(target_id);
                    if self.remove_post_or_reply_locally(target_id) {
                        timeline_changed = true;
                    }
                }
                continue;
            }

            if !self.deletion_tracker.is_deleted(target_id) {
                accepted_any = true;
                self.deletion_tracker
                    .record_pending_deletion(target_id, &parsed.deleter_pubkey);
            }
        }

        if !accepted_any {
            return PlaceFeedIngestOutcome::rejected();
        }

        let gateway_forwards = match parsed.matched_geohash.as_deref() {
            Some(cell) => self.collect_relay_gateway_forwards(
                event,
                cell,
                from_relay,
                allow_historical_gateway_forward,
                now_secs,
            ),
            None => Vec::new(),
        };

        PlaceFeedIngestOutcome {
            accepted: true,
            matched_geohash: parsed.matched_geohash,
            timeline_changed,
            needs_expiry_timer: false,
            engagement_notification: None,
            gateway_forwards,
            schedule_live_missing_target_sweep: false,
            schedule_deletion_watch: false,
        }
    }

    /// Optimistically inserts a locally published post or reply into the timeline.
    /// Returns `true` if inserted (not already present in `note_ids`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_optimistic_post(
        &mut self,
        event: &NostrEvent,
        geohash: &str,
        nickname: Option<String>,
        urgent: bool,
        teleported: bool,
        expires_at_secs: Option<i64>,
        reply_to: Option<&PlaceFeedThreadReference>,
        attachments: &[PlaceFeedMediaAttachment],
    ) -> bool {
        let id = event.id.trim().to_ascii_lowercase();
        if self.note_ids.contains(&id) {
            return false;
        }
        let pubkey = event.pubkey.trim().to_ascii_lowercase();
        let geohash_lower = geohash.trim().to_ascii_lowercase();
        let parsed_exp = expires_at_secs.or_else(|| {
            event
                .tags
                .iter()
                .find(|t| t.len() >= 2 && t[0].eq_ignore_ascii_case("expiration"))
                .and_then(|t| parse_expiration_epoch_secs(&t[1]))
        });
        let pow_difficulty = validated_pow_difficulty(&id, &event.tags);
        let root_event_id = reply_to.map(|r| r.root_event_id.trim().to_ascii_lowercase());
        let reply_to_event_id = reply_to
            .and_then(|r| r.reply_event_id.as_deref())
            .map(|r| r.trim().to_ascii_lowercase());

        let post = PlaceFeedPost {
            id: id.clone(),
            pubkey,
            content: event.content.clone(),
            created_at_secs: event.created_at,
            nickname: nickname.and_then(|n| sanitize_place_feed_nickname(&n)),
            geohash: geohash_lower.clone(),
            expires_at_secs: parsed_exp,
            is_urgent: urgent,
            root_event_id: root_event_id.clone(),
            reply_to_event_id,
            pow_difficulty,
            is_teleported: teleported,
            attachments: attachments
                .iter()
                .take(PLACE_FEED_MAX_ATTACHMENTS_PER_NOTE)
                .cloned()
                .collect(),
        };

        self.record_note_id(&id);
        if let Some(ref root) = root_event_id {
            self.insert_reply_sorted(post, root);
        } else {
            self.put_cached_root(
                id,
                CachedRootEvent {
                    event: event.clone(),
                    geohash: geohash_lower,
                    expires_at_secs: parsed_exp,
                },
            );
            self.insert_post_sorted(post);
            self.enforce_memory_cap();
        }
        if self.state != PlaceFeedSessionState::Ready {
            self.state = PlaceFeedSessionState::Ready;
        }
        true
    }

    /// Plans toggling a reaction on `post_id` (in `post_geohash`), resolving whether the user
    /// already reacted under the target cell persona, public identity, or any neighboring cell persona.
    pub fn plan_reaction_toggle(
        &self,
        emoji: &str,
        post_id: &str,
        post_geohash: &str,
        own_target_cell_pubkey: &str,
        own_public_pubkey: Option<&str>,
    ) -> Option<PlaceFeedReactionToggleAction> {
        let normalized_emoji = normalize_reaction_content(emoji)?;
        let target_id = post_id.trim().to_ascii_lowercase();
        let target_geohash = if post_geohash.trim().is_empty() {
            self.target_geohash.clone()?
        } else {
            post_geohash.trim().to_ascii_lowercase()
        };

        let own_place_hex = own_target_cell_pubkey.trim().to_ascii_lowercase();
        let public_hex = own_public_pubkey
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty());

        let actors = self
            .reaction_actors_by_target
            .get(&target_id)
            .and_then(|m| m.get(&normalized_emoji));

        let own_actor = if actors.is_some_and(|set| set.contains(&own_place_hex)) {
            Some(own_place_hex.clone())
        } else if let Some(ref pub_hex) = public_hex {
            if actors.is_some_and(|set| set.contains(pub_hex)) {
                Some(pub_hex.clone())
            } else {
                actors.and_then(|set| {
                    set.iter()
                        .find(|a| self.own_cell_pubkeys.contains_key(*a))
                        .cloned()
                })
            }
        } else {
            actors.and_then(|set| {
                set.iter()
                    .find(|a| self.own_cell_pubkeys.contains_key(*a))
                    .cloned()
            })
        };

        if let Some(actor_pubkey) = own_actor {
            let key = (
                target_id.clone(),
                normalized_emoji.clone(),
                actor_pubkey.clone(),
            );
            let mut ids: Vec<String> = Vec::new();
            if let Some(id) = self.own_reaction_event_ids.get(&key) {
                ids.push(id.clone());
            }
            for event_id in &self.reaction_meta_order {
                if let Some(meta) = self.reaction_meta_by_event_id.get(event_id) {
                    if meta.target_id == target_id
                        && meta.emoji == normalized_emoji
                        && meta.actor_pubkey == actor_pubkey
                        && !ids.contains(event_id)
                    {
                        ids.push(event_id.clone());
                    }
                }
            }
            let is_public_identity = public_hex.as_deref() == Some(actor_pubkey.as_str());
            let actor_cell = if actor_pubkey == own_place_hex {
                Some(target_geohash.clone())
            } else if is_public_identity {
                None
            } else {
                self.own_cell_pubkeys.get(&actor_pubkey).cloned()
            };
            Some(PlaceFeedReactionToggleAction::Remove {
                target_id,
                emoji: normalized_emoji,
                target_geohash,
                actor_pubkey,
                actor_cell,
                is_public_identity,
                reaction_event_ids: ids,
            })
        } else {
            Some(PlaceFeedReactionToggleAction::Add {
                target_id,
                emoji: normalized_emoji,
                target_geohash,
            })
        }
    }

    /// Commits a published optimistic reaction addition.
    pub fn record_optimistic_reaction_added(
        &mut self,
        target_id: &str,
        emoji: &str,
        actor_pubkey: &str,
        reaction_event_id: &str,
    ) -> bool {
        let eid = reaction_event_id.trim().to_ascii_lowercase();
        let tid = target_id.trim().to_ascii_lowercase();
        let actor = actor_pubkey.trim().to_ascii_lowercase();
        self.record_reaction_event_id(&eid);
        self.apply_reaction(&tid, emoji, &actor, &eid)
    }

    /// Records a retracted reaction event tombstone (and removes reaction if `finalize_removal`).
    pub fn record_retracted_reaction_event(
        &mut self,
        target_id: &str,
        emoji: &str,
        actor_pubkey: &str,
        reaction_event_id: &str,
        finalize_removal: bool,
    ) {
        let tid = target_id.trim().to_ascii_lowercase();
        let eid = reaction_event_id.trim().to_ascii_lowercase();
        let actor = actor_pubkey.trim().to_ascii_lowercase();
        let key = (tid.clone(), emoji.to_string(), actor.clone());
        self.remove_reaction_meta_entry(&eid);
        self.deletion_tracker.record_deleted(&eid);
        if self.own_reaction_event_ids.get(&key).map(String::as_str) == Some(eid.as_str()) {
            self.own_reaction_event_ids.remove(&key);
        }
        if finalize_removal {
            self.own_reaction_event_ids.remove(&key);
            self.remove_reaction(&tid, emoji, &actor);
        }
    }

    /// Records a locally published post deletion tombstone and removes the post/reply from memory.
    pub fn record_optimistic_post_deleted(&mut self, post_id: &str) -> bool {
        let tid = post_id.trim().to_ascii_lowercase();
        self.deletion_tracker.record_deleted(&tid);
        self.remove_post_or_reply_locally(&tid)
    }

    /// Resolves the cell a reply should be published into: root post's cell, else parent reply's cell.
    pub fn thread_geohash(&self, reply: &PlaceFeedThreadReference) -> Option<String> {
        let root_id = reply.root_event_id.trim().to_ascii_lowercase();
        if let Some(root) = self.posts.iter().find(|p| p.id == root_id) {
            if !root.geohash.is_empty() {
                return Some(root.geohash.clone());
            }
        }
        let parent_id = reply.reply_event_id.as_deref()?.trim().to_ascii_lowercase();
        self.replies_by_root_id
            .get(&root_id)?
            .iter()
            .find(|r| r.id == parent_id && !r.geohash.is_empty())
            .map(|r| r.geohash.clone())
    }

    /// Computes gateway forwards for a locally published online event (cached root first, then event).
    pub fn plan_local_gateway_forwards(
        &mut self,
        event: &NostrEvent,
        cell: &str,
        now_secs: i64,
    ) -> Vec<PlaceFeedGatewayForward> {
        self.collect_gateway_forwards_inner(event, cell, now_secs)
    }

    /// Prunes NIP-40 expired posts and replies (`expires_at_secs <= now_secs`), keeping `note_ids`
    /// tombstones intact so relay replay cannot resurrect expired posts.
    /// Returns the number of evicted posts + replies.
    pub fn prune_expired_posts(&mut self, now_secs: i64) -> usize {
        let mut evicted_targets: HashSet<String> = HashSet::new();
        let mut removed_count = 0usize;

        let mut kept_posts = Vec::with_capacity(self.posts.len());
        for post in std::mem::take(&mut self.posts) {
            if post.expires_at_secs.is_some_and(|exp| exp <= now_secs) {
                self.live_root_ids.remove(&post.id);
                self.live_note_ids.remove(&post.id);
                self.remove_cached_root(&post.id);
                evicted_targets.insert(post.id.clone());
                removed_count += 1;
                if let Some(thread) = self.replies_by_root_id.remove(&post.id) {
                    for reply in thread {
                        self.live_note_ids.remove(&reply.id);
                        evicted_targets.insert(reply.id);
                        removed_count += 1;
                    }
                }
            } else {
                kept_posts.push(post);
            }
        }
        self.posts = kept_posts;

        let mut empty_roots = Vec::new();
        for (root_id, thread) in &mut self.replies_by_root_id {
            let before = thread.len();
            thread.retain(|reply| {
                let expired = reply.expires_at_secs.is_some_and(|exp| exp <= now_secs);
                if expired {
                    self.live_note_ids.remove(&reply.id);
                    evicted_targets.insert(reply.id.clone());
                }
                !expired
            });
            removed_count += before - thread.len();
            if thread.is_empty() {
                empty_roots.push(root_id.clone());
            }
        }
        for root_id in empty_roots {
            self.replies_by_root_id.remove(&root_id);
        }

        if self.replies_by_root_id.len() < PLACE_FEED_MAX_TRACKED_REPLY_THREADS {
            self.next_reply_orphan_sweep_at = PLACE_FEED_MAX_TRACKED_REPLY_THREADS;
        }
        if !evicted_targets.is_empty() {
            self.prune_reaction_state(&evicted_targets);
        }
        removed_count
    }

    /// Allocates the next batch of missing parent/reaction-target IDs to fetch by ID within the
    /// per-session budget (`300` total, `100` per batch). Records `sub_id` for arrival tracking.
    pub fn start_missing_target_fetch(&mut self, sub_id: &str, is_live_sweep: bool) -> Vec<String> {
        let budget = PLACE_FEED_MAX_MISSING_TARGETS_PER_SESSION
            .saturating_sub(self.missing_targets_requested.len());
        if budget == 0 {
            return Vec::new();
        }
        let max_batch = PLACE_FEED_MAX_MISSING_TARGET_FETCH.min(budget);
        let mut batch = Vec::new();
        let mut seen = HashSet::new();

        for id in self
            .replies_by_root_id
            .keys()
            .chain(self.reaction_actors_by_target.keys())
        {
            if batch.len() >= max_batch {
                break;
            }
            if id.len() != 64
                || !is_valid_hex_identifier(id)
                || self.note_ids.contains(id)
                || self.deletion_tracker.is_deleted(id)
                || self.missing_targets_requested.contains(id)
                || !seen.insert(id.clone())
            {
                continue;
            }
            batch.push(id.clone());
        }

        if batch.is_empty() {
            return batch;
        }
        let sub_key = sub_id.to_string();
        let mut pending = HashSet::with_capacity(batch.len());
        for id in &batch {
            self.missing_targets_requested.insert(id.clone());
            pending.insert(id.clone());
        }
        self.missing_target_fetches.insert(sub_key.clone(), pending);
        if is_live_sweep {
            self.live_missing_target_sub_ids.insert(sub_key);
        }
        batch
    }

    /// Rolls back a missing-target fetch registration if relay subscription creation failed.
    pub fn rollback_missing_target_fetch(&mut self, sub_id: &str) {
        if let Some(ids) = self.missing_target_fetches.remove(sub_id) {
            for id in ids {
                self.missing_targets_requested.remove(&id);
            }
        }
        self.live_missing_target_sub_ids.remove(sub_id);
    }

    /// Marks an arrived event on `sub_id`; returns `true` when every target for `sub_id` has arrived
    /// and the caller should immediately unsubscribe `sub_id`.
    pub fn note_missing_target_arrived(&mut self, sub_id: &str, event_id: &str) -> bool {
        let lower = event_id.trim().to_ascii_lowercase();
        let completed = if let Some(remaining) = self.missing_target_fetches.get_mut(sub_id) {
            remaining.remove(&lower);
            remaining.is_empty()
        } else {
            false
        };
        if completed {
            self.missing_target_fetches.remove(sub_id);
            self.live_missing_target_sub_ids.remove(sub_id);
        }
        completed
    }

    pub fn is_live_missing_target_sub(&self, sub_id: &str) -> bool {
        self.live_missing_target_sub_ids.contains(sub_id)
    }

    pub fn close_missing_target_sub(&mut self, sub_id: &str) {
        self.missing_target_fetches.remove(sub_id);
        self.live_missing_target_sub_ids.remove(sub_id);
    }

    /// Computes the desired `#e` deletion watch ID set (newest `200` posts+replies plus up to
    /// `50` most recent reaction event IDs, max `250` total). Returns `Some(ids)` only when
    /// non-empty and changed since the last committed watch set.
    pub fn next_deletion_watch_ids(&self) -> Option<Vec<String>> {
        let mut all_notes: Vec<(&str, i64)> = self
            .posts
            .iter()
            .map(|p| (p.id.as_str(), p.created_at_secs))
            .chain(
                self.replies_by_root_id
                    .values()
                    .flat_map(|list| list.iter().map(|r| (r.id.as_str(), r.created_at_secs))),
            )
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut all_notes, |a, b| {
            b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0))
        });

        let mut selected: Vec<String> = Vec::with_capacity(PLACE_FEED_MAX_DELETION_WATCH_IDS);
        let mut seen: HashSet<String> = HashSet::new();

        for (id, _) in all_notes
            .into_iter()
            .take(PLACE_FEED_MAX_DELETION_WATCH_NOTES)
        {
            if id.len() == 64 && is_valid_hex_identifier(id) && seen.insert(id.to_string()) {
                selected.push(id.to_string());
            }
        }

        for event_id in self.reaction_meta_order.iter().rev() {
            if selected.len() >= PLACE_FEED_MAX_DELETION_WATCH_IDS {
                break;
            }
            if event_id.len() == 64
                && is_valid_hex_identifier(event_id)
                && self.reaction_meta_by_event_id.contains_key(event_id)
                && seen.insert(event_id.clone())
            {
                selected.push(event_id.clone());
            }
        }

        if selected.is_empty() || seen == self.deletion_watch_ids {
            None
        } else {
            Some(selected)
        }
    }

    pub fn commit_deletion_watch_ids(&mut self, ids: &[String]) {
        self.deletion_watch_ids = ids.iter().cloned().collect();
    }

    pub fn snapshot(&self) -> PlaceFeedTimelineSnapshot {
        PlaceFeedTimelineSnapshot {
            state: self.state,
            initial_load_complete: self.initial_load_complete,
            target_geohash: self.target_geohash.clone(),
            location_name: self.location_name.clone(),
            subscribed_geohashes: self.subscribed_geohashes.clone(),
            posts: self.posts.clone(),
            replies_by_root_id: self.replies_by_root_id.clone(),
            reactions_by_post_id: self.reactions_by_post_id.clone(),
            has_any_expiring_post: self.has_any_expiring_post(),
        }
    }

    /// Clears timeline state while keeping target/identities.
    pub fn clear_timeline_data(&mut self) {
        self.posts.clear();
        self.replies_by_root_id.clear();
        self.reactions_by_post_id.clear();
        self.note_ids.clear();
        self.live_root_ids.clear();
        self.live_note_ids.clear();
        self.cached_root_order.clear();
        self.cached_root_events.clear();
        self.forwarded_gateway_root_ids.clear();
        self.reaction_event_ids.clear();
        self.reaction_actors_by_target.clear();
        self.reaction_emoji_order_by_target.clear();
        self.own_reaction_event_ids.clear();
        self.reaction_meta_order.clear();
        self.reaction_meta_by_event_id.clear();
        self.deletion_tracker.clear();
        self.next_reply_orphan_sweep_at = PLACE_FEED_MAX_TRACKED_REPLY_THREADS;
        self.next_reaction_orphan_sweep_at = PLACE_FEED_MAX_TRACKED_REACTION_TARGETS;
        self.missing_targets_requested.clear();
        self.missing_target_fetches.clear();
        self.live_missing_target_sub_ids.clear();
        self.deletion_watch_ids.clear();
    }

    /// Full stop & clear (e.g. live location revoked or panic wipe).
    pub fn reset_all(&mut self) {
        self.session_generation = self.session_generation.wrapping_add(1);
        self.state = PlaceFeedSessionState::Idle;
        self.initial_load_complete = false;
        self.target_geohash = None;
        self.location_name = None;
        self.is_live_derived = false;
        self.subscribed_geohashes.clear();
        self.valid_geohashes.clear();
        self.own_place_pubkey = None;
        self.own_cell_pubkeys.clear();
        self.own_public_pubkey = None;
        self.clear_timeline_data();
    }

    // -----------------------------------------------------------------------
    // Internal Helpers
    // -----------------------------------------------------------------------

    fn first_valid_geohash_tag(&self, tags: &[Vec<String>]) -> Option<String> {
        for tag in tags {
            if tag.len() >= 2 && tag[0].eq_ignore_ascii_case("g") {
                let candidate = tag[1].trim().to_ascii_lowercase();
                if self.valid_geohashes.contains(&candidate) {
                    return Some(candidate);
                }
            }
        }
        None
    }

    fn put_cached_root(&mut self, id: String, entry: CachedRootEvent) {
        if self.cached_root_events.contains_key(&id) {
            self.cached_root_order.retain(|k| k != &id);
        }
        while self.cached_root_events.len() >= PLACE_FEED_MAX_POSTS_IN_MEMORY {
            let Some(oldest) = self.cached_root_order.pop_front() else {
                break;
            };
            self.cached_root_events.remove(&oldest);
        }
        self.cached_root_order.push_back(id.clone());
        self.cached_root_events.insert(id, entry);
    }

    fn remove_cached_root(&mut self, id: &str) {
        if self.cached_root_events.remove(id).is_some() {
            self.cached_root_order.retain(|k| k != id);
        }
    }

    fn insert_post_sorted(&mut self, post: PlaceFeedPost) {
        let mut low = 0usize;
        let mut high = self.posts.len();
        while low < high {
            let mid = low + (high - low) / 2;
            if self.posts[mid].created_at_secs >= post.created_at_secs {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        self.live_root_ids.insert(post.id.clone());
        self.live_note_ids.insert(post.id.clone());
        self.posts.insert(low, post);
    }

    fn insert_reply_sorted(&mut self, reply: PlaceFeedPost, root_id: &str) {
        let root_key = root_id.to_ascii_lowercase();
        if !self.replies_by_root_id.contains_key(&root_key)
            && self.replies_by_root_id.len() >= self.next_reply_orphan_sweep_at
        {
            let orphans: Vec<String> = self
                .replies_by_root_id
                .keys()
                .filter(|k| !self.live_root_ids.contains(*k))
                .cloned()
                .collect();
            if orphans.is_empty() {
                self.next_reply_orphan_sweep_at =
                    self.replies_by_root_id.len() + PLACE_FEED_REPLY_ORPHAN_SWEEP_STEP;
            } else {
                let to_evict = (self.replies_by_root_id.len() / 4).max(1);
                for orphan in orphans.into_iter().take(to_evict) {
                    if let Some(evicted_thread) = self.replies_by_root_id.remove(&orphan) {
                        for r in evicted_thread {
                            self.live_note_ids.remove(&r.id);
                            self.note_ids.remove(&r.id);
                        }
                    }
                }
                self.next_reply_orphan_sweep_at =
                    PLACE_FEED_MAX_TRACKED_REPLY_THREADS.max(self.replies_by_root_id.len());
            }
        }

        let thread = self.replies_by_root_id.entry(root_key).or_default();
        let mut low = 0usize;
        let mut high = thread.len();
        while low < high {
            let mid = low + (high - low) / 2;
            if thread[mid].created_at_secs <= reply.created_at_secs {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        self.live_note_ids.insert(reply.id.clone());
        thread.insert(low, reply);

        if thread.len() > PLACE_FEED_MAX_REPLIES_PER_THREAD {
            let overflow = thread.len() - PLACE_FEED_MAX_REPLIES_PER_THREAD;
            for evicted in thread.drain(..overflow) {
                self.live_note_ids.remove(&evicted.id);
            }
        }
    }

    fn enforce_memory_cap(&mut self) {
        if self.posts.len() <= PLACE_FEED_MAX_POSTS_IN_MEMORY {
            return;
        }
        let mut evicted_targets = HashSet::new();
        let evicted_posts: Vec<PlaceFeedPost> =
            self.posts.drain(PLACE_FEED_MAX_POSTS_IN_MEMORY..).collect();
        for post in evicted_posts {
            self.live_root_ids.remove(&post.id);
            self.live_note_ids.remove(&post.id);
            self.remove_cached_root(&post.id);
            evicted_targets.insert(post.id.clone());
            if let Some(thread) = self.replies_by_root_id.remove(&post.id) {
                for reply in thread {
                    self.live_note_ids.remove(&reply.id);
                    evicted_targets.insert(reply.id);
                }
            }
        }
        if self.replies_by_root_id.len() < PLACE_FEED_MAX_TRACKED_REPLY_THREADS {
            self.next_reply_orphan_sweep_at = PLACE_FEED_MAX_TRACKED_REPLY_THREADS;
        }
        self.prune_reaction_state(&evicted_targets);
    }

    fn prune_reaction_state(&mut self, evicted_targets: &HashSet<String>) {
        if evicted_targets.is_empty() {
            return;
        }
        for tid in evicted_targets {
            self.reaction_actors_by_target.remove(tid);
            self.reaction_emoji_order_by_target.remove(tid);
            self.reactions_by_post_id.remove(tid);
        }
        if self.reaction_actors_by_target.len() < PLACE_FEED_MAX_TRACKED_REACTION_TARGETS {
            self.next_reaction_orphan_sweep_at = PLACE_FEED_MAX_TRACKED_REACTION_TARGETS;
        }
        let stale_event_ids: Vec<String> = self
            .reaction_meta_by_event_id
            .iter()
            .filter(|(_, meta)| evicted_targets.contains(&meta.target_id))
            .map(|(eid, _)| eid.clone())
            .collect();
        for eid in stale_event_ids {
            self.remove_reaction_meta_entry(&eid);
        }
        self.own_reaction_event_ids
            .retain(|(tid, _, _), _| !evicted_targets.contains(tid));
    }

    fn record_note_id(&mut self, id: &str) {
        self.note_ids.insert(id.to_string());
        let threshold = (PLACE_FEED_MAX_POSTS_IN_MEMORY * 4)
            .max(self.live_note_ids.len() + PLACE_FEED_MAX_POSTS_IN_MEMORY * 2);
        if self.note_ids.len() > threshold {
            self.note_ids = self.live_note_ids.clone();
            self.note_ids.insert(id.to_string());
        }
    }

    fn remove_reaction_meta_entry(&mut self, event_id: &str) {
        if self.reaction_meta_by_event_id.remove(event_id).is_some() {
            self.reaction_meta_order.retain(|k| k != event_id);
        }
    }

    fn record_reaction_event_id(&mut self, id: &str) {
        self.reaction_event_ids.insert(id.to_string());
        if self.reaction_event_ids.len() <= PLACE_FEED_MAX_TRACKED_REACTION_EVENTS {
            return;
        }

        let own_ids: HashSet<String> = self.own_reaction_event_ids.values().cloned().collect();
        let mut to_evict: Vec<(String, ReactionMeta)> = Vec::new();
        let mut evict_set: HashSet<String> = HashSet::new();

        for event_id in &self.reaction_meta_order {
            if let Some(meta) = self.reaction_meta_by_event_id.get(event_id) {
                if !own_ids.contains(event_id) && !self.live_note_ids.contains(&meta.target_id) {
                    evict_set.insert(event_id.clone());
                    to_evict.push((event_id.clone(), meta.clone()));
                }
            }
        }

        let mut remaining = self
            .reaction_meta_by_event_id
            .len()
            .saturating_sub(to_evict.len());
        if remaining > PLACE_FEED_MAX_TRACKED_REACTION_EVENTS {
            let target_remaining = PLACE_FEED_MAX_TRACKED_REACTION_EVENTS / 2;
            for event_id in &self.reaction_meta_order {
                if remaining <= target_remaining {
                    break;
                }
                if own_ids.contains(event_id) || evict_set.contains(event_id) {
                    continue;
                }
                if let Some(meta) = self.reaction_meta_by_event_id.get(event_id) {
                    evict_set.insert(event_id.clone());
                    to_evict.push((event_id.clone(), meta.clone()));
                    remaining = remaining.saturating_sub(1);
                }
            }
        }

        if !to_evict.is_empty() {
            let mut backing_counts: HashMap<ReactionMeta, usize> = HashMap::new();
            for meta in self.reaction_meta_by_event_id.values() {
                *backing_counts.entry(meta.clone()).or_insert(0) += 1;
            }
            let mut touched_targets: HashSet<String> = HashSet::new();
            for (event_id, meta) in to_evict {
                self.reaction_meta_by_event_id.remove(&event_id);
                let count = backing_counts.entry(meta.clone()).or_insert(0);
                *count = count.saturating_sub(1);
                if *count == 0 {
                    if let Some(emoji_map) = self.reaction_actors_by_target.get_mut(&meta.target_id)
                    {
                        if let Some(actors) = emoji_map.get_mut(&meta.emoji) {
                            actors.remove(&meta.actor_pubkey);
                            if actors.is_empty() {
                                emoji_map.remove(&meta.emoji);
                                if let Some(order) =
                                    self.reaction_emoji_order_by_target.get_mut(&meta.target_id)
                                {
                                    order.retain(|e| e != &meta.emoji);
                                }
                            }
                        }
                        if emoji_map.is_empty() {
                            self.reaction_actors_by_target.remove(&meta.target_id);
                            self.reaction_emoji_order_by_target.remove(&meta.target_id);
                        }
                    }
                    touched_targets.insert(meta.target_id);
                }
            }
            self.reaction_meta_order
                .retain(|k| self.reaction_meta_by_event_id.contains_key(k));
            for tid in touched_targets {
                self.rebuild_aggregated_reactions(&tid);
            }
        }

        self.reaction_event_ids
            .retain(|k| self.reaction_meta_by_event_id.contains_key(k) || own_ids.contains(k));
        self.reaction_event_ids.insert(id.to_string());
    }

    fn apply_reaction(
        &mut self,
        target_id: &str,
        emoji: &str,
        actor_pubkey: &str,
        event_id: &str,
    ) -> bool {
        let norm_target = target_id.to_ascii_lowercase();
        let norm_actor = actor_pubkey.to_ascii_lowercase();
        let norm_event_id = event_id.to_ascii_lowercase();

        if !self.reaction_actors_by_target.contains_key(&norm_target)
            && self.reaction_actors_by_target.len() >= self.next_reaction_orphan_sweep_at
        {
            let orphans: Vec<String> = self
                .reaction_actors_by_target
                .keys()
                .filter(|k| !self.live_note_ids.contains(*k))
                .cloned()
                .collect();
            if orphans.is_empty() {
                self.next_reaction_orphan_sweep_at =
                    self.reaction_actors_by_target.len() + PLACE_FEED_REACTION_ORPHAN_SWEEP_STEP;
            } else {
                let to_evict = (self.reaction_actors_by_target.len() / 4).max(1);
                let evicted: HashSet<String> = orphans.into_iter().take(to_evict).collect();
                for orphan in &evicted {
                    self.reaction_actors_by_target.remove(orphan);
                    self.reaction_emoji_order_by_target.remove(orphan);
                    self.reactions_by_post_id.remove(orphan);
                }
                // Forget the events too, or their reactions would be refused as already seen when
                // a relay sends them again after the note arrives.
                let reaction_event_ids = &mut self.reaction_event_ids;
                self.reaction_meta_by_event_id.retain(|event_id, meta| {
                    let keep = !evicted.contains(&meta.target_id);
                    if !keep {
                        reaction_event_ids.remove(event_id);
                    }
                    keep
                });
                self.reaction_meta_order
                    .retain(|k| self.reaction_meta_by_event_id.contains_key(k));
                self.next_reaction_orphan_sweep_at = PLACE_FEED_MAX_TRACKED_REACTION_TARGETS
                    .max(self.reaction_actors_by_target.len());
            }
        }

        if !self.reaction_meta_by_event_id.contains_key(&norm_event_id) {
            self.reaction_meta_order.push_back(norm_event_id.clone());
        }
        self.reaction_meta_by_event_id.insert(
            norm_event_id.clone(),
            ReactionMeta {
                target_id: norm_target.clone(),
                emoji: emoji.to_string(),
                actor_pubkey: norm_actor.clone(),
            },
        );

        let emoji_map = self
            .reaction_actors_by_target
            .entry(norm_target.clone())
            .or_default();
        let actors = emoji_map.entry(emoji.to_string()).or_default();
        let newly_added = actors.insert(norm_actor.clone());

        if self.is_own_pubkey(&norm_actor) {
            let key = (norm_target.clone(), emoji.to_string(), norm_actor.clone());
            self.own_reaction_event_ids.insert(key, norm_event_id);
        }

        if newly_added {
            let order = self
                .reaction_emoji_order_by_target
                .entry(norm_target.clone())
                .or_default();
            if !order.iter().any(|e| e == emoji) {
                order.push(emoji.to_string());
            }
            self.rebuild_aggregated_reactions(&norm_target);
        }
        newly_added
    }

    fn remove_reaction(&mut self, target_id: &str, emoji: &str, actor_pubkey: &str) -> bool {
        let norm_target = target_id.to_ascii_lowercase();
        let norm_actor = actor_pubkey.to_ascii_lowercase();
        let Some(emoji_map) = self.reaction_actors_by_target.get_mut(&norm_target) else {
            return false;
        };
        let Some(actors) = emoji_map.get_mut(emoji) else {
            return false;
        };
        if !actors.remove(&norm_actor) {
            return false;
        }
        if actors.is_empty() {
            emoji_map.remove(emoji);
            if let Some(order) = self.reaction_emoji_order_by_target.get_mut(&norm_target) {
                order.retain(|e| e != emoji);
            }
        }
        if emoji_map.is_empty() {
            self.reaction_actors_by_target.remove(&norm_target);
            self.reaction_emoji_order_by_target.remove(&norm_target);
        }
        self.rebuild_aggregated_reactions(&norm_target);
        true
    }

    fn rebuild_aggregated_reactions(&mut self, target_id: &str) {
        let Some(emoji_map) = self.reaction_actors_by_target.get(target_id) else {
            self.reactions_by_post_id.remove(target_id);
            return;
        };
        let order = self
            .reaction_emoji_order_by_target
            .get(target_id)
            .cloned()
            .unwrap_or_else(|| emoji_map.keys().cloned().collect());
        let mut aggregated = Vec::new();
        for emoji in order {
            if let Some(actors) = emoji_map.get(&emoji) {
                if !actors.is_empty() {
                    let includes_own = actors.iter().any(|a| self.is_own_pubkey(a));
                    aggregated.push(PlaceFeedAggregatedReaction {
                        emoji,
                        count: actors.len() as u32,
                        includes_own,
                    });
                }
            }
        }
        if aggregated.is_empty() {
            self.reactions_by_post_id.remove(target_id);
        } else {
            self.reactions_by_post_id
                .insert(target_id.to_string(), aggregated);
        }
    }

    fn rebuild_all_aggregated_reactions(&mut self) {
        let keys: Vec<String> = self.reaction_actors_by_target.keys().cloned().collect();
        for tid in keys {
            self.rebuild_aggregated_reactions(&tid);
        }
    }

    fn clear_reactions_for_target(&mut self, norm_target: &str) {
        self.reaction_actors_by_target.remove(norm_target);
        self.reaction_emoji_order_by_target.remove(norm_target);
        self.reactions_by_post_id.remove(norm_target);
        self.own_reaction_event_ids
            .retain(|(tid, _, _), _| tid != norm_target);
        let removed_any_meta = self
            .reaction_meta_by_event_id
            .values()
            .any(|meta| meta.target_id == norm_target);
        if removed_any_meta {
            self.reaction_meta_by_event_id
                .retain(|_, meta| meta.target_id != norm_target);
            self.reaction_meta_order
                .retain(|eid| self.reaction_meta_by_event_id.contains_key(eid));
        }
    }

    fn remove_post_or_reply_locally(&mut self, target_id: &str) -> bool {
        let norm = target_id.to_ascii_lowercase();
        let mut changed = false;
        if let Some(idx) = self.posts.iter().position(|p| p.id == norm) {
            self.posts.remove(idx);
            self.live_root_ids.remove(&norm);
            self.live_note_ids.remove(&norm);
            self.remove_cached_root(&norm);
            changed = true;
        }
        let mut empty_root = None;
        for (root_id, thread) in &mut self.replies_by_root_id {
            if let Some(idx) = thread.iter().position(|r| r.id == norm) {
                thread.remove(idx);
                self.live_note_ids.remove(&norm);
                changed = true;
                if thread.is_empty() {
                    empty_root = Some(root_id.clone());
                }
                break;
            }
        }
        if let Some(root_id) = empty_root {
            self.replies_by_root_id.remove(&root_id);
        }
        if changed {
            self.clear_reactions_for_target(&norm);
        }
        changed
    }

    fn find_loaded_note(&self, note_id: &str) -> Option<&PlaceFeedPost> {
        let norm = note_id.to_ascii_lowercase();
        if let Some(p) = self.posts.iter().find(|p| p.id == norm) {
            return Some(p);
        }
        for thread in self.replies_by_root_id.values() {
            if let Some(r) = thread.iter().find(|r| r.id == norm) {
                return Some(r);
            }
        }
        None
    }

    fn format_place_label(&self, fallback_cell: &str) -> String {
        if let Some(ref name) = self.location_name {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        let gh = self.target_geohash.as_deref().unwrap_or(fallback_cell);
        format!("#{gh}")
    }

    fn anon_name(pubkey: &str) -> String {
        let suffix: String = pubkey
            .chars()
            .rev()
            .take(4)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        format!("anon#{suffix}")
    }

    fn has_any_own_pubkey(&self) -> bool {
        self.own_place_pubkey.is_some()
            || self.own_public_pubkey.is_some()
            || !self.own_cell_pubkeys.is_empty()
    }

    fn maybe_notify_reply_on_own_post(
        &self,
        reply: &PlaceFeedPost,
        raw_created_at_secs: i64,
        now_secs: i64,
    ) -> Option<PlaceFeedEngagementNotification> {
        if !self.initial_load_complete || !self.has_any_own_pubkey() {
            return None;
        }
        if now_secs.abs_diff(raw_created_at_secs)
            > PLACE_FEED_LIVE_ENGAGEMENT_NOTIFY_WINDOW_SECS as u64
        {
            return None;
        }
        if self.is_own_pubkey(&reply.pubkey) {
            return None;
        }
        let parent_id = reply
            .reply_to_event_id
            .as_deref()
            .or(reply.root_event_id.as_deref())?;
        let target_note = self.find_loaded_note(parent_id).or_else(|| {
            reply
                .root_event_id
                .as_deref()
                .and_then(|r| self.find_loaded_note(r))
        })?;
        if !self.is_own_pubkey(&target_note.pubkey) {
            return None;
        }
        let sender_nickname = reply
            .nickname
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| Self::anon_name(&reply.pubkey));
        Some(PlaceFeedEngagementNotification {
            place_label: self.format_place_label(&reply.geohash),
            sender_nickname,
            body: reply.content.clone(),
            is_reaction: false,
            reaction_text: None,
        })
    }

    fn maybe_notify_reaction_on_own_post(
        &self,
        event: &NostrEvent,
        target_id: &str,
        emoji: &str,
        author_pubkey: &str,
        matched_cell: &str,
        now_secs: i64,
    ) -> Option<PlaceFeedEngagementNotification> {
        if !self.initial_load_complete || !self.has_any_own_pubkey() {
            return None;
        }
        if now_secs.abs_diff(event.created_at)
            > PLACE_FEED_LIVE_ENGAGEMENT_NOTIFY_WINDOW_SECS as u64
        {
            return None;
        }
        if self.is_own_pubkey(author_pubkey) {
            return None;
        }
        let target_note = self.find_loaded_note(target_id)?;
        if !self.is_own_pubkey(&target_note.pubkey) {
            return None;
        }
        let tag_nick = event
            .tags
            .iter()
            .find(|t| t.len() >= 2 && t[0].eq_ignore_ascii_case("n"))
            .and_then(|t| sanitize_place_feed_nickname(&t[1]));
        let sender_nickname = tag_nick
            .or_else(|| {
                self.posts
                    .iter()
                    .find(|p| p.pubkey.eq_ignore_ascii_case(author_pubkey))
                    .and_then(|p| p.nickname.clone())
            })
            .or_else(|| {
                self.replies_by_root_id
                    .values()
                    .flat_map(|list| list.iter())
                    .find(|r| r.pubkey.eq_ignore_ascii_case(author_pubkey))
                    .and_then(|r| r.nickname.clone())
            })
            .unwrap_or_else(|| Self::anon_name(author_pubkey));

        Some(PlaceFeedEngagementNotification {
            place_label: self.format_place_label(matched_cell),
            sender_nickname,
            body: target_note.content.clone(),
            is_reaction: true,
            reaction_text: Some(emoji.to_string()),
        })
    }

    fn collect_relay_gateway_forwards(
        &mut self,
        event: &NostrEvent,
        matched_cell: &str,
        from_relay: bool,
        allow_historical_gateway_forward: bool,
        now_secs: i64,
    ) -> Vec<PlaceFeedGatewayForward> {
        if !from_relay {
            return Vec::new();
        }
        if !allow_historical_gateway_forward
            && now_secs.abs_diff(event.created_at) > PLACE_FEED_GATEWAY_BACKFILL_WINDOW_SECS as u64
        {
            return Vec::new();
        }
        self.collect_gateway_forwards_inner(event, matched_cell, now_secs)
    }

    fn collect_gateway_forwards_inner(
        &mut self,
        event: &NostrEvent,
        matched_cell: &str,
        now_secs: i64,
    ) -> Vec<PlaceFeedGatewayForward> {
        let mut out = Vec::new();
        let referenced_root_id = if event.kind == EventKind::TextNote.as_u32() {
            parse_thread_reference(&event.tags).map(|r| r.root_event_id)
        } else if event.kind == EventKind::Reaction.as_u32() {
            parse_reaction_target(event).map(|r| r.target_event_id)
        } else {
            None
        };

        if let Some(ref rid) = referenced_root_id {
            if !self.forwarded_gateway_root_ids.contains(rid)
                && !self.deletion_tracker.is_deleted(rid)
            {
                if let Some(cached) = self.cached_root_events.get(rid).cloned() {
                    let not_expired = cached.expires_at_secs.is_none_or(|exp| exp > now_secs);
                    let age_delta = now_secs.saturating_sub(cached.event.created_at);
                    let within_window = (-PLACE_FEED_GATEWAY_BACKFILL_WINDOW_SECS
                        ..=PLACE_FEED_GATEWAY_CACHED_ROOT_MAX_AGE_SECS)
                        .contains(&age_delta);
                    if not_expired && within_window {
                        self.forwarded_gateway_root_ids.insert(rid.clone());
                        out.push(PlaceFeedGatewayForward {
                            event: cached.event,
                            geohash: cached.geohash,
                        });
                    }
                }
            }
        } else if event.kind == EventKind::TextNote.as_u32() {
            self.forwarded_gateway_root_ids
                .insert(event.id.trim().to_ascii_lowercase());
        }
        if self.forwarded_gateway_root_ids.len() > MAX_FORWARDED_GATEWAY_ROOTS {
            // Only a cached root can be forwarded again, so the others need no marker.
            let cached = &self.cached_root_events;
            self.forwarded_gateway_root_ids
                .retain(|id| cached.contains_key(id));
        }

        out.push(PlaceFeedGatewayForward {
            event: event.clone(),
            geohash: matched_cell.to_ascii_lowercase(),
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_keypair;
    use crate::protocol::{
        create_delete_event, create_geohash_reaction_event, create_geohash_text_note,
        GeohashTextNoteOptions,
    };

    #[test]
    fn posts_sort_descending_replies_sort_ascending_and_caps_enforce() {
        let mut session = PlaceFeedSession::new();
        assert!(session
            .open_place("u4pruy", Some("Harbor".into()), false, false, false)
            .unwrap());

        let kp = generate_keypair().unwrap();
        let now = 1_700_000_000i64;
        let opts = GeohashTextNoteOptions {
            nickname: Some("alice".into()),
            ..Default::default()
        };
        let older =
            create_geohash_text_note("older", "u4pruy", &kp.private_key_hex, &opts, now - 10)
                .unwrap();
        let newer =
            create_geohash_text_note("newer", "u4pruy", &kp.private_key_hex, &opts, now).unwrap();

        let o1 = session.ingest_verified_event(&older, true, false, false, now);
        let o2 = session.ingest_verified_event(&newer, true, false, false, now);
        assert!(o1.accepted && o2.accepted);
        assert_eq!(
            session
                .posts()
                .iter()
                .map(|p| p.content.as_str())
                .collect::<Vec<_>>(),
            vec!["newer", "older"]
        );

        let reply_opts_late = GeohashTextNoteOptions {
            reply_to: Some(PlaceFeedThreadReference {
                root_event_id: older.id.clone(),
                reply_event_id: None,
                reply_author_pubkey: Some(kp.public_key_hex.clone()),
            }),
            ..Default::default()
        };
        let r2 = create_geohash_text_note(
            "reply-2",
            "u4pruy",
            &kp.private_key_hex,
            &reply_opts_late,
            now + 5,
        )
        .unwrap();
        let r1 = create_geohash_text_note(
            "reply-1",
            "u4pruy",
            &kp.private_key_hex,
            &reply_opts_late,
            now + 1,
        )
        .unwrap();
        session.ingest_verified_event(&r2, true, false, false, now + 10);
        session.ingest_verified_event(&r1, true, false, false, now + 10);
        assert_eq!(
            session
                .replies_for_root(&older.id)
                .iter()
                .map(|r| r.content.as_str())
                .collect::<Vec<_>>(),
            vec!["reply-1", "reply-2"]
        );
    }

    #[test]
    fn multi_backing_reaction_deletion_keeps_reaction_until_all_retracted() {
        let mut session = PlaceFeedSession::new();
        session
            .open_place("u4pruy", None, false, false, false)
            .unwrap();
        let kp = generate_keypair().unwrap();
        let now = 1_700_000_000i64;
        let post = create_geohash_text_note(
            "hello",
            "u4pruy",
            &kp.private_key_hex,
            &GeohashTextNoteOptions::default(),
            now,
        )
        .unwrap();
        session.ingest_verified_event(&post, true, false, false, now);

        let rx1 = create_geohash_reaction_event(
            "🔥",
            &post.id,
            Some(&kp.public_key_hex),
            "u4pruy",
            &kp.private_key_hex,
            now + 1,
        )
        .unwrap();
        let rx2 = create_geohash_reaction_event(
            "🔥",
            &post.id,
            Some(&kp.public_key_hex),
            "u4pruy",
            &kp.private_key_hex,
            now + 2,
        )
        .unwrap();
        session.ingest_verified_event(&rx1, true, false, false, now + 2);
        session.ingest_verified_event(&rx2, true, false, false, now + 2);
        assert_eq!(session.reactions_for_post(&post.id).len(), 1);
        assert_eq!(session.reactions_for_post(&post.id)[0].count, 1);

        // Deleting only rx1 must keep the reaction because rx2 still backs it.
        let del1 =
            create_delete_event(&rx1.id, &kp.private_key_hex, Some("u4pruy"), now + 3).unwrap();
        session.ingest_verified_event(&del1, true, false, false, now + 3);
        assert_eq!(session.reactions_for_post(&post.id).len(), 1);

        // Deleting rx2 removes the reaction completely.
        let del2 =
            create_delete_event(&rx2.id, &kp.private_key_hex, Some("u4pruy"), now + 4).unwrap();
        session.ingest_verified_event(&del2, true, false, false, now + 4);
        assert!(session.reactions_for_post(&post.id).is_empty());
    }

    #[test]
    fn nip40_expiry_prunes_posts_and_blocks_replay_resurrection() {
        let mut session = PlaceFeedSession::new();
        session
            .open_place("u4pruy", None, false, false, false)
            .unwrap();
        let kp = generate_keypair().unwrap();
        let now = 1_700_000_000i64;
        let opts = GeohashTextNoteOptions {
            expires_at_secs: Some(now + 60),
            ..Default::default()
        };
        let post = create_geohash_text_note("ephemeral", "u4pruy", &kp.private_key_hex, &opts, now)
            .unwrap();
        let out = session.ingest_verified_event(&post, true, false, false, now);
        assert!(out.accepted && out.needs_expiry_timer);
        assert_eq!(session.posts().len(), 1);

        assert_eq!(session.prune_expired_posts(now + 59), 0);
        assert_eq!(session.prune_expired_posts(now + 60), 1);
        assert!(session.posts().is_empty());
        assert!(!session.has_any_expiring_post());

        // Replay must not resurrect pruned post.
        let replay = session.ingest_verified_event(&post, true, false, false, now + 50);
        assert!(!replay.accepted);
    }

    #[test]
    fn missing_target_budget_and_gateway_cached_root_forwarding() {
        let mut session = PlaceFeedSession::new();
        session
            .open_place("u4pruy", Some("Pier".into()), false, false, false)
            .unwrap();
        let author = generate_keypair().unwrap();
        let replier = generate_keypair().unwrap();
        let now = 1_700_000_000i64;
        session.set_own_identities(
            "u4pruy",
            &[(author.public_key_hex.clone(), "u4pruy".into())],
            None,
        );

        // Historical root post (2 hours old -> not forwarded on arrival, but cached for 24h)
        let root = create_geohash_text_note(
            "old root",
            "u4pruy",
            &author.private_key_hex,
            &GeohashTextNoteOptions::default(),
            now - 7_200,
        )
        .unwrap();
        let root_out = session.ingest_verified_event(&root, true, false, false, now);
        assert!(root_out.accepted);
        assert!(root_out.gateway_forwards.is_empty());

        session.on_primary_eose(true);

        // Live reply triggers BOTH cached-root gateway forward AND own-post engagement notification!
        let reply = create_geohash_text_note(
            "nice post!",
            "u4pruy",
            &replier.private_key_hex,
            &GeohashTextNoteOptions {
                nickname: Some("bob".into()),
                reply_to: Some(PlaceFeedThreadReference {
                    root_event_id: root.id.clone(),
                    reply_event_id: None,
                    reply_author_pubkey: Some(author.public_key_hex.clone()),
                }),
                ..Default::default()
            },
            now,
        )
        .unwrap();
        let reply_out = session.ingest_verified_event(&reply, true, false, false, now);
        assert!(reply_out.accepted);
        assert_eq!(reply_out.gateway_forwards.len(), 2);
        assert_eq!(reply_out.gateway_forwards[0].event.id, root.id);
        assert_eq!(reply_out.gateway_forwards[1].event.id, reply.id);
        let notif = reply_out
            .engagement_notification
            .expect("expected reply notif");
        assert_eq!(notif.place_label, "Pier");
        assert_eq!(notif.sender_nickname, "bob");
        assert!(!notif.is_reaction);

        // Missing target fetch picks up an orphan reply's root ID and closes on arrival.
        let orphan_root_id = "ab".repeat(32);
        let orphan_reply = create_geohash_text_note(
            "orphan",
            "u4pruy",
            &replier.private_key_hex,
            &GeohashTextNoteOptions {
                reply_to: Some(PlaceFeedThreadReference {
                    root_event_id: orphan_root_id.clone(),
                    reply_event_id: None,
                    reply_author_pubkey: None,
                }),
                ..Default::default()
            },
            now,
        )
        .unwrap();
        session.ingest_verified_event(&orphan_reply, true, false, false, now);
        let batch = session.start_missing_target_fetch("sub-miss-1", true);
        assert_eq!(batch, vec![orphan_root_id.clone()]);
        assert!(session.is_live_missing_target_sub("sub-miss-1"));
        assert!(session.note_missing_target_arrived("sub-miss-1", &orphan_root_id));
        assert!(!session.is_live_missing_target_sub("sub-miss-1"));
    }

    #[test]
    fn pending_deletion_blocks_late_arriving_note_and_enforces_author_match() {
        let mut session = PlaceFeedSession::new();
        session
            .open_place("u4pruy", None, false, false, false)
            .unwrap();
        let author = generate_keypair().unwrap();
        let attacker = generate_keypair().unwrap();
        let now = 1_700_000_000i64;
        let post = create_geohash_text_note(
            "target",
            "u4pruy",
            &author.private_key_hex,
            &GeohashTextNoteOptions::default(),
            now,
        )
        .unwrap();

        // Attacker tries to pre-delete author's post: ignored when author's note arrives.
        let fake_del =
            create_delete_event(&post.id, &attacker.private_key_hex, Some("u4pruy"), now + 1)
                .unwrap();
        session.ingest_verified_event(&fake_del, true, false, false, now + 1);
        let out = session.ingest_verified_event(&post, true, false, false, now + 2);
        assert!(out.accepted);

        // Author's own deletion succeeds and removes the post.
        let real_del =
            create_delete_event(&post.id, &author.private_key_hex, Some("u4pruy"), now + 3)
                .unwrap();
        let del_out = session.ingest_verified_event(&real_del, true, false, false, now + 3);
        assert!(del_out.accepted && del_out.timeline_changed);
        assert!(session.posts().is_empty());
    }
}
