//! UniFFI bindings for the sans-I/O `PlaceFeedSession` engine.

use std::collections::HashMap;
use std::sync::Mutex;

use bitchat_nostr as nostr;

use crate::nostr::{NostrError, NostrEvent, PlaceFeedMediaAttachment, PlaceFeedThreadReference};

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PlaceFeedSessionStateFfi {
    Idle,
    NoRelays,
    Connecting,
    Loading,
    Ready,
}

impl From<nostr::PlaceFeedSessionState> for PlaceFeedSessionStateFfi {
    fn from(s: nostr::PlaceFeedSessionState) -> Self {
        match s {
            nostr::PlaceFeedSessionState::Idle => Self::Idle,
            nostr::PlaceFeedSessionState::NoRelays => Self::NoRelays,
            nostr::PlaceFeedSessionState::Connecting => Self::Connecting,
            nostr::PlaceFeedSessionState::Loading => Self::Loading,
            nostr::PlaceFeedSessionState::Ready => Self::Ready,
        }
    }
}

impl From<PlaceFeedSessionStateFfi> for nostr::PlaceFeedSessionState {
    fn from(s: PlaceFeedSessionStateFfi) -> Self {
        match s {
            PlaceFeedSessionStateFfi::Idle => Self::Idle,
            PlaceFeedSessionStateFfi::NoRelays => Self::NoRelays,
            PlaceFeedSessionStateFfi::Connecting => Self::Connecting,
            PlaceFeedSessionStateFfi::Loading => Self::Loading,
            PlaceFeedSessionStateFfi::Ready => Self::Ready,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlaceFeedPostFfi {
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

impl From<nostr::PlaceFeedPost> for PlaceFeedPostFfi {
    fn from(p: nostr::PlaceFeedPost) -> Self {
        Self {
            id: p.id,
            pubkey: p.pubkey,
            content: p.content,
            created_at_secs: p.created_at_secs,
            nickname: p.nickname,
            geohash: p.geohash,
            expires_at_secs: p.expires_at_secs,
            is_urgent: p.is_urgent,
            root_event_id: p.root_event_id,
            reply_to_event_id: p.reply_to_event_id,
            pow_difficulty: p.pow_difficulty,
            is_teleported: p.is_teleported,
            attachments: p.attachments.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlaceFeedAggregatedReactionFfi {
    pub emoji: String,
    pub count: u32,
    pub includes_own: bool,
}

impl From<nostr::PlaceFeedAggregatedReaction> for PlaceFeedAggregatedReactionFfi {
    fn from(r: nostr::PlaceFeedAggregatedReaction) -> Self {
        Self {
            emoji: r.emoji,
            count: r.count,
            includes_own: r.includes_own,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlaceFeedEngagementNotificationFfi {
    pub place_label: String,
    pub sender_nickname: String,
    pub body: String,
    pub is_reaction: bool,
    pub reaction_text: Option<String>,
}

impl From<nostr::PlaceFeedEngagementNotification> for PlaceFeedEngagementNotificationFfi {
    fn from(n: nostr::PlaceFeedEngagementNotification) -> Self {
        Self {
            place_label: n.place_label,
            sender_nickname: n.sender_nickname,
            body: n.body,
            is_reaction: n.is_reaction,
            reaction_text: n.reaction_text,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlaceFeedGatewayForwardFfi {
    pub event: NostrEvent,
    pub geohash: String,
}

impl From<nostr::PlaceFeedGatewayForward> for PlaceFeedGatewayForwardFfi {
    fn from(f: nostr::PlaceFeedGatewayForward) -> Self {
        Self {
            event: f.event.into(),
            geohash: f.geohash,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlaceFeedIngestOutcomeFfi {
    pub accepted: bool,
    pub matched_geohash: Option<String>,
    pub timeline_changed: bool,
    pub needs_expiry_timer: bool,
    pub engagement_notification: Option<PlaceFeedEngagementNotificationFfi>,
    pub gateway_forwards: Vec<PlaceFeedGatewayForwardFfi>,
    pub schedule_live_missing_target_sweep: bool,
    pub schedule_deletion_watch: bool,
}

impl From<nostr::PlaceFeedIngestOutcome> for PlaceFeedIngestOutcomeFfi {
    fn from(o: nostr::PlaceFeedIngestOutcome) -> Self {
        Self {
            accepted: o.accepted,
            matched_geohash: o.matched_geohash,
            timeline_changed: o.timeline_changed,
            needs_expiry_timer: o.needs_expiry_timer,
            engagement_notification: o.engagement_notification.map(Into::into),
            gateway_forwards: o.gateway_forwards.into_iter().map(Into::into).collect(),
            schedule_live_missing_target_sweep: o.schedule_live_missing_target_sweep,
            schedule_deletion_watch: o.schedule_deletion_watch,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PlaceFeedReactionToggleActionFfi {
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

impl From<nostr::PlaceFeedReactionToggleAction> for PlaceFeedReactionToggleActionFfi {
    fn from(a: nostr::PlaceFeedReactionToggleAction) -> Self {
        match a {
            nostr::PlaceFeedReactionToggleAction::Add {
                target_id,
                emoji,
                target_geohash,
            } => Self::Add {
                target_id,
                emoji,
                target_geohash,
            },
            nostr::PlaceFeedReactionToggleAction::Remove {
                target_id,
                emoji,
                target_geohash,
                actor_pubkey,
                actor_cell,
                is_public_identity,
                reaction_event_ids,
            } => Self::Remove {
                target_id,
                emoji,
                target_geohash,
                actor_pubkey,
                actor_cell,
                is_public_identity,
                reaction_event_ids,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlaceFeedCellPubkeyEntry {
    pub pubkey_hex: String,
    pub cell: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlaceFeedTimelineSnapshotFfi {
    pub state: PlaceFeedSessionStateFfi,
    pub initial_load_complete: bool,
    pub target_geohash: Option<String>,
    pub location_name: Option<String>,
    pub subscribed_geohashes: Vec<String>,
    pub posts: Vec<PlaceFeedPostFfi>,
    pub replies_by_root_id: HashMap<String, Vec<PlaceFeedPostFfi>>,
    pub reactions_by_post_id: HashMap<String, Vec<PlaceFeedAggregatedReactionFfi>>,
    pub has_any_expiring_post: bool,
}

impl From<nostr::PlaceFeedTimelineSnapshot> for PlaceFeedTimelineSnapshotFfi {
    fn from(s: nostr::PlaceFeedTimelineSnapshot) -> Self {
        Self {
            state: s.state.into(),
            initial_load_complete: s.initial_load_complete,
            target_geohash: s.target_geohash,
            location_name: s.location_name,
            subscribed_geohashes: s.subscribed_geohashes,
            posts: s.posts.into_iter().map(Into::into).collect(),
            replies_by_root_id: s
                .replies_by_root_id
                .into_iter()
                .map(|(k, v)| (k, v.into_iter().map(Into::into).collect()))
                .collect(),
            reactions_by_post_id: s
                .reactions_by_post_id
                .into_iter()
                .map(|(k, v)| (k, v.into_iter().map(Into::into).collect()))
                .collect(),
            has_any_expiring_post: s.has_any_expiring_post,
        }
    }
}

#[uniffi::export]
pub fn place_feed_compute_cells(geohash: String, include_neighbors: bool) -> Vec<String> {
    nostr::place_feed_compute_cells(&geohash, include_neighbors)
}

#[derive(Default, uniffi::Object)]
pub struct PlaceFeedSession {
    inner: Mutex<nostr::PlaceFeedSession>,
}

#[uniffi::export]
impl PlaceFeedSession {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn session_generation(&self) -> u64 {
        self.inner.lock().unwrap().session_generation()
    }

    pub fn state(&self) -> PlaceFeedSessionStateFfi {
        self.inner.lock().unwrap().state().into()
    }

    pub fn set_state(&self, state: PlaceFeedSessionStateFfi) {
        self.inner.lock().unwrap().set_state(state.into());
    }

    pub fn initial_load_complete(&self) -> bool {
        self.inner.lock().unwrap().initial_load_complete()
    }

    pub fn target_geohash(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .target_geohash()
            .map(str::to_owned)
    }

    pub fn subscribed_geohashes(&self) -> Vec<String> {
        self.inner.lock().unwrap().subscribed_geohashes().to_vec()
    }

    pub fn is_deleted(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().is_deleted(&event_id)
    }

    pub fn is_own_pubkey(&self, pubkey_hex: String) -> bool {
        self.inner.lock().unwrap().is_own_pubkey(&pubkey_hex)
    }

    pub fn has_any_expiring_post(&self) -> bool {
        self.inner.lock().unwrap().has_any_expiring_post()
    }

    pub fn open_place(
        &self,
        geohash: String,
        location_name: Option<String>,
        is_live_derived: bool,
        include_neighbors: bool,
        has_active_subscription: bool,
    ) -> Result<bool, NostrError> {
        self.inner
            .lock()
            .unwrap()
            .open_place(
                &geohash,
                location_name,
                is_live_derived,
                include_neighbors,
                has_active_subscription,
            )
            .map_err(|reason| NostrError::InvalidEvent {
                reason: reason.to_owned(),
            })
    }

    pub fn prepare_refresh(&self, include_neighbors: bool, preserve_timeline: bool) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .prepare_refresh(include_neighbors, preserve_timeline)
    }

    pub fn set_own_identities(
        &self,
        center_geohash: String,
        cell_pubkeys: Vec<PlaceFeedCellPubkeyEntry>,
        public_pubkey: Option<String>,
    ) {
        let pairs: Vec<(String, String)> = cell_pubkeys
            .into_iter()
            .map(|e| (e.pubkey_hex, e.cell))
            .collect();
        self.inner.lock().unwrap().set_own_identities(
            &center_geohash,
            &pairs,
            public_pubkey.as_deref(),
        );
    }

    pub fn remember_own_cell_pubkey(&self, pubkey_hex: String, cell: String) {
        self.inner
            .lock()
            .unwrap()
            .remember_own_cell_pubkey(&pubkey_hex, &cell);
    }

    pub fn on_primary_eose(&self, any_relay_connected: bool) -> PlaceFeedSessionStateFfi {
        self.inner
            .lock()
            .unwrap()
            .on_primary_eose(any_relay_connected)
            .into()
    }

    pub fn ingest_verified_event(
        &self,
        event: NostrEvent,
        from_relay: bool,
        allow_historical_gateway_forward: bool,
        is_sender_blocked: bool,
        now_secs: i64,
    ) -> PlaceFeedIngestOutcomeFfi {
        let core_event: nostr::NostrEvent = event.into();
        self.inner
            .lock()
            .unwrap()
            .ingest_verified_event(
                &core_event,
                from_relay,
                allow_historical_gateway_forward,
                is_sender_blocked,
                now_secs,
            )
            .into()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_optimistic_post(
        &self,
        event: NostrEvent,
        geohash: String,
        nickname: Option<String>,
        urgent: bool,
        teleported: bool,
        expires_at_secs: Option<i64>,
        reply_to: Option<PlaceFeedThreadReference>,
        attachments: Vec<PlaceFeedMediaAttachment>,
    ) -> bool {
        let core_event: nostr::NostrEvent = event.into();
        let core_reply: Option<nostr::PlaceFeedThreadReference> = reply_to.map(Into::into);
        let core_attachments: Vec<nostr::PlaceFeedMediaAttachment> =
            attachments.into_iter().map(Into::into).collect();
        self.inner.lock().unwrap().record_optimistic_post(
            &core_event,
            &geohash,
            nickname,
            urgent,
            teleported,
            expires_at_secs,
            core_reply.as_ref(),
            &core_attachments,
        )
    }

    pub fn plan_reaction_toggle(
        &self,
        emoji: String,
        post_id: String,
        post_geohash: String,
        own_target_cell_pubkey: String,
        own_public_pubkey: Option<String>,
    ) -> Option<PlaceFeedReactionToggleActionFfi> {
        self.inner
            .lock()
            .unwrap()
            .plan_reaction_toggle(
                &emoji,
                &post_id,
                &post_geohash,
                &own_target_cell_pubkey,
                own_public_pubkey.as_deref(),
            )
            .map(Into::into)
    }

    pub fn record_optimistic_reaction_added(
        &self,
        target_id: String,
        emoji: String,
        actor_pubkey: String,
        reaction_event_id: String,
    ) -> bool {
        self.inner.lock().unwrap().record_optimistic_reaction_added(
            &target_id,
            &emoji,
            &actor_pubkey,
            &reaction_event_id,
        )
    }

    pub fn record_retracted_reaction_event(
        &self,
        target_id: String,
        emoji: String,
        actor_pubkey: String,
        reaction_event_id: String,
        finalize_removal: bool,
    ) {
        self.inner.lock().unwrap().record_retracted_reaction_event(
            &target_id,
            &emoji,
            &actor_pubkey,
            &reaction_event_id,
            finalize_removal,
        );
    }

    pub fn record_optimistic_post_deleted(&self, post_id: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .record_optimistic_post_deleted(&post_id)
    }

    pub fn thread_geohash(&self, reply: PlaceFeedThreadReference) -> Option<String> {
        let core_reply: nostr::PlaceFeedThreadReference = reply.into();
        self.inner.lock().unwrap().thread_geohash(&core_reply)
    }

    pub fn plan_local_gateway_forwards(
        &self,
        event: NostrEvent,
        cell: String,
        now_secs: i64,
    ) -> Vec<PlaceFeedGatewayForwardFfi> {
        let core_event: nostr::NostrEvent = event.into();
        self.inner
            .lock()
            .unwrap()
            .plan_local_gateway_forwards(&core_event, &cell, now_secs)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn prune_expired_posts(&self, now_secs: i64) -> u32 {
        self.inner.lock().unwrap().prune_expired_posts(now_secs) as u32
    }

    pub fn start_missing_target_fetch(&self, sub_id: String, is_live_sweep: bool) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .start_missing_target_fetch(&sub_id, is_live_sweep)
    }

    pub fn rollback_missing_target_fetch(&self, sub_id: String) {
        self.inner
            .lock()
            .unwrap()
            .rollback_missing_target_fetch(&sub_id);
    }

    pub fn note_missing_target_arrived(&self, sub_id: String, event_id: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .note_missing_target_arrived(&sub_id, &event_id)
    }

    pub fn is_live_missing_target_sub(&self, sub_id: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .is_live_missing_target_sub(&sub_id)
    }

    pub fn close_missing_target_sub(&self, sub_id: String) {
        self.inner.lock().unwrap().close_missing_target_sub(&sub_id);
    }

    pub fn next_deletion_watch_ids(&self) -> Option<Vec<String>> {
        self.inner.lock().unwrap().next_deletion_watch_ids()
    }

    pub fn commit_deletion_watch_ids(&self, ids: Vec<String>) {
        self.inner.lock().unwrap().commit_deletion_watch_ids(&ids);
    }

    pub fn snapshot(&self) -> PlaceFeedTimelineSnapshotFfi {
        self.inner.lock().unwrap().snapshot().into()
    }

    pub fn clear_timeline_data(&self) {
        self.inner.lock().unwrap().clear_timeline_data();
    }

    pub fn reset_all(&self) {
        self.inner.lock().unwrap().reset_all();
    }
}
