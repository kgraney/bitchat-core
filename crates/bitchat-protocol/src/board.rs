//! Sans-I/O Bulletin Board store, unified mesh+Nostr notice merger, and urgent pin alert
//! coalescer matching iOS `BoardStore.swift`, `UnifiedNotices.swift`, and `BoardAlertsModel.swift`.

use std::collections::{HashMap, HashSet};

use bitchat_wire::{
    BitchatPacket, BoardPostPacket, BoardTombstonePacket, BoardWire, MessageType,
    BOARD_MAX_LIFETIME_MS, BOARD_POST_ID_LEN, BOARD_SIGNING_KEY_LEN,
};

pub const BOARD_MAX_POSTS: usize = 200;
pub const BOARD_MAX_POSTS_PER_AUTHOR: usize = 5;
pub const BOARD_ORPHAN_TOMBSTONE_LIFETIME_MS: u64 = BOARD_MAX_LIFETIME_MS;
pub const BOARD_MAX_ORPHAN_TOMBSTONES: usize = 100;
pub const BOARD_MAX_ORPHAN_TOMBSTONES_PER_AUTHOR: usize = 5;
pub const BOARD_MAX_TOMBSTONES: usize = 400;
pub const BOARD_MAX_TOMBSTONES_PER_AUTHOR: usize = 20;
/// Allowance for clock skew between peers (1 hour).
pub const BOARD_CLOCK_SKEW_MS: u64 = 60 * 60 * 1000;

/// Window for heuristically matching a mesh board post with its Nostr-bridged kind-1 copy (15 min).
pub const UNIFIED_NOTICE_BRIDGE_DEDUPE_WINDOW_SECS: u64 = 15 * 60;
/// Posts older than 30 min at arrival are backfilled history (badge only, no inline alert).
pub const BOARD_ALERT_INLINE_RECENCY_MS: u64 = 30 * 60 * 1000;
/// Urgent arrivals within 4 s collapse into a single summary alert per scope.
pub const BOARD_ALERT_COLLAPSE_DELAY_MS: u64 = 4_000;
pub const BOARD_ALERT_CONTENT_MAX_CHARS: usize = 120;

/// Outcome of ingesting a verified board packet, gating whether the transport should relay it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoardIngestResult {
    /// New post or tombstone accepted (stays valid mesh-wide even if locally evicted by quota).
    Accepted,
    /// Already known; nothing changed.
    Duplicate,
    /// Invalid, expired, clock-skewed, or already deleted; do not relay.
    Rejected,
}

/// Persistence record mirroring iOS `BoardStore.PersistedEntry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardPersistedEntry {
    pub raw_packet: Vec<u8>,
    pub retain_until_ms: Option<u64>,
    pub is_orphan: bool,
}

#[derive(Debug, Clone)]
struct StoredPost {
    post: BoardPostPacket,
    packet: BitchatPacket,
    raw_packet: Vec<u8>,
}

#[derive(Debug, Clone)]
struct StoredTombstone {
    tombstone: BoardTombstonePacket,
    packet: BitchatPacket,
    raw_packet: Vec<u8>,
    retain_until_ms: u64,
    is_orphan: bool,
}

/// Sans-I/O persistent bulletin-board state machine.
///
/// Enforces clock-skew bounds (`±1h`), expiry, author-key-authenticated deletions,
/// per-author & global post caps, and orphan-tombstone DoS caps.
#[derive(Debug, Default, Clone)]
pub struct BoardStore {
    posts: Vec<StoredPost>,
    tombstones: Vec<StoredTombstone>,
}

impl BoardStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn post_count(&self) -> usize {
        self.posts.len()
    }

    pub fn tombstone_count(&self) -> usize {
        self.tombstones.len()
    }

    /// Ingests an already-signature-verified `BoardWire` payload + its outer `BitchatPacket`.
    /// Returns `(BoardIngestResult, newly_retained_post)` where `newly_retained_post` is `Some`
    /// iff a brand-new post was accepted AND remained in the store after quota enforcement.
    pub fn ingest_verified(
        &mut self,
        wire: BoardWire,
        packet: BitchatPacket,
        raw_packet: Vec<u8>,
        now_ms: u64,
    ) -> (BoardIngestResult, Option<BoardPostPacket>) {
        self.ingest_inner(wire, packet, raw_packet, now_ms, None, None)
    }

    /// Restores persisted raw packets from disk using `verify_wire` fail-closed.
    pub fn restore_persisted<F>(
        &mut self,
        entries: &[BoardPersistedEntry],
        now_ms: u64,
        verify_wire: F,
    ) -> usize
    where
        F: Fn(&BoardWire) -> bool,
    {
        let mut restored = 0usize;
        for entry in entries {
            let Ok(packet) = bitchat_wire::decode(&entry.raw_packet) else {
                continue;
            };
            if packet.packet_type != MessageType::BoardPost.as_u8() {
                continue;
            }
            let Ok(wire) = BoardWire::decode(&packet.payload) else {
                continue;
            };
            if !verify_wire(&wire) {
                continue;
            }
            let (res, _) = self.ingest_inner(
                wire,
                packet,
                entry.raw_packet.clone(),
                now_ms,
                entry.retain_until_ms,
                Some(entry.is_orphan),
            );
            if res == BoardIngestResult::Accepted {
                restored += 1;
            }
        }
        restored
    }

    /// Exports raw packets and tombstone retention deadlines for durable persistence.
    pub fn export_persisted(&mut self, now_ms: u64) -> Vec<BoardPersistedEntry> {
        self.prune_expired(now_ms);
        let mut out = Vec::with_capacity(self.posts.len() + self.tombstones.len());
        for p in &self.posts {
            out.push(BoardPersistedEntry {
                raw_packet: p.raw_packet.clone(),
                retain_until_ms: None,
                is_orphan: false,
            });
        }
        for t in &self.tombstones {
            out.push(BoardPersistedEntry {
                raw_packet: t.raw_packet.clone(),
                retain_until_ms: Some(t.retain_until_ms),
                is_orphan: t.is_orphan,
            });
        }
        out
    }

    /// Live posts scoped to `geohash` (`""` for the mesh-local board).
    pub fn posts_for_geohash(&mut self, geohash: &str, now_ms: u64) -> Vec<BoardPostPacket> {
        self.prune_expired(now_ms);
        self.posts
            .iter()
            .filter(|s| s.post.geohash == geohash)
            .map(|s| s.post.clone())
            .collect()
    }

    /// All currently live posts across all scopes.
    pub fn all_posts(&mut self, now_ms: u64) -> Vec<BoardPostPacket> {
        self.prune_expired(now_ms);
        self.posts.iter().map(|s| s.post.clone()).collect()
    }

    /// Raw outer packets (live posts + live tombstones) for gossip sync rounds.
    pub fn sync_candidates(&mut self, now_ms: u64) -> Vec<BitchatPacket> {
        self.prune_expired(now_ms);
        let mut out = Vec::with_capacity(self.posts.len() + self.tombstones.len());
        out.extend(self.posts.iter().map(|p| p.packet.clone()));
        out.extend(self.tombstones.iter().map(|t| t.packet.clone()));
        out
    }

    /// Drops expired posts and tombstones. Returns `true` if anything was pruned.
    pub fn prune_expired(&mut self, now_ms: u64) -> bool {
        let posts_before = self.posts.len();
        let tombs_before = self.tombstones.len();
        self.posts.retain(|s| s.post.expires_at_ms > now_ms);
        self.tombstones.retain(|t| t.retain_until_ms > now_ms);
        self.posts.len() != posts_before || self.tombstones.len() != tombs_before
    }

    /// Panic wipe: drop all in-memory board state.
    pub fn wipe(&mut self) {
        self.posts.clear();
        self.tombstones.clear();
    }

    fn ingest_inner(
        &mut self,
        wire: BoardWire,
        packet: BitchatPacket,
        raw_packet: Vec<u8>,
        now_ms: u64,
        retain_until_override: Option<u64>,
        persisted_is_orphan: Option<bool>,
    ) -> (BoardIngestResult, Option<BoardPostPacket>) {
        self.prune_expired(now_ms);
        match wire {
            BoardWire::Post(post) => self.ingest_post(post, packet, raw_packet, now_ms),
            BoardWire::Tombstone(tombstone) => (
                self.ingest_tombstone(
                    tombstone,
                    packet,
                    raw_packet,
                    now_ms,
                    retain_until_override,
                    persisted_is_orphan,
                ),
                None,
            ),
        }
    }

    fn ingest_post(
        &mut self,
        post: BoardPostPacket,
        packet: BitchatPacket,
        raw_packet: Vec<u8>,
        now_ms: u64,
    ) -> (BoardIngestResult, Option<BoardPostPacket>) {
        if post.validate_fields().is_err() {
            return (BoardIngestResult::Rejected, None);
        }
        if !board_post_timestamps_acceptable(post.created_at_ms, post.expires_at_ms, now_ms) {
            return (BoardIngestResult::Rejected, None);
        }
        if self.tombstones.iter().any(|t| {
            t.tombstone.post_id == post.post_id
                && t.tombstone.author_signing_key == post.author_signing_key
        }) {
            return (BoardIngestResult::Rejected, None);
        }
        if self.posts.iter().any(|p| p.post.post_id == post.post_id) {
            return (BoardIngestResult::Duplicate, None);
        }

        let post_id = post.post_id;
        let author = post.author_signing_key;
        self.posts.push(StoredPost {
            post: post.clone(),
            packet,
            raw_packet,
        });

        let author_count = self
            .posts
            .iter()
            .filter(|p| p.post.author_signing_key == author)
            .count();
        if author_count > BOARD_MAX_POSTS_PER_AUTHOR {
            self.evict_oldest_posts(Some(author), BOARD_MAX_POSTS_PER_AUTHOR);
        }
        if self.posts.len() > BOARD_MAX_POSTS {
            self.evict_oldest_posts(None, BOARD_MAX_POSTS);
        }

        let retained = self
            .posts
            .iter()
            .any(|p| p.post.post_id == post_id)
            .then_some(post);
        (BoardIngestResult::Accepted, retained)
    }

    fn ingest_tombstone(
        &mut self,
        tombstone: BoardTombstonePacket,
        packet: BitchatPacket,
        raw_packet: Vec<u8>,
        now_ms: u64,
        retain_until_override: Option<u64>,
        persisted_is_orphan: Option<bool>,
    ) -> BoardIngestResult {
        if self.tombstones.iter().any(|t| {
            t.tombstone.post_id == tombstone.post_id
                && t.tombstone.author_signing_key == tombstone.author_signing_key
        }) {
            return BoardIngestResult::Duplicate;
        }

        let max_retain = board_tombstone_max_retain_ms(tombstone.deleted_at_ms, now_ms);
        let (retain_until_ms, is_orphan) = if let Some(idx) = self
            .posts
            .iter()
            .position(|p| p.post.post_id == tombstone.post_id)
        {
            let target = &self.posts[idx].post;
            if target.author_signing_key != tombstone.author_signing_key {
                return BoardIngestResult::Rejected;
            }
            let expires_at = target.expires_at_ms;
            self.posts.remove(idx);
            self.tombstones.retain(|t| {
                !(t.tombstone.post_id == tombstone.post_id
                    && t.tombstone.author_signing_key != tombstone.author_signing_key)
            });
            (expires_at, false)
        } else if let Some(override_ms) = retain_until_override {
            (
                override_ms.min(max_retain),
                persisted_is_orphan.unwrap_or(false),
            )
        } else {
            (max_retain, true)
        };

        if retain_until_ms <= now_ms {
            return BoardIngestResult::Rejected;
        }

        let author = tombstone.author_signing_key;
        self.tombstones.push(StoredTombstone {
            tombstone,
            packet,
            raw_packet,
            retain_until_ms,
            is_orphan,
        });
        if is_orphan {
            self.enforce_orphan_tombstone_caps(author);
        }
        self.enforce_total_tombstone_caps(author);
        BoardIngestResult::Accepted
    }

    fn evict_oldest_posts(
        &mut self,
        author_filter: Option<[u8; BOARD_SIGNING_KEY_LEN]>,
        keep: usize,
    ) {
        let mut candidates: Vec<(u64, [u8; BOARD_POST_ID_LEN])> = self
            .posts
            .iter()
            .filter(|p| author_filter.is_none_or(|a| p.post.author_signing_key == a))
            .map(|p| (p.post.created_at_ms, p.post.post_id))
            .collect();
        if candidates.len() <= keep {
            return;
        }
        bitchat_wire::compact_sort_unstable_by(&mut candidates, |(ta, ia), (tb, ib)| {
            ta.cmp(tb).then_with(|| ia.cmp(ib))
        });
        let drop_count = candidates.len() - keep;
        let victims: HashSet<[u8; BOARD_POST_ID_LEN]> = candidates
            .into_iter()
            .take(drop_count)
            .map(|(_, id)| id)
            .collect();
        self.posts.retain(|p| !victims.contains(&p.post.post_id));
    }

    fn enforce_orphan_tombstone_caps(&mut self, author: [u8; BOARD_SIGNING_KEY_LEN]) {
        let author_orphans: Vec<([u8; BOARD_POST_ID_LEN], [u8; BOARD_SIGNING_KEY_LEN])> = self
            .tombstones
            .iter()
            .filter(|t| t.is_orphan && t.tombstone.author_signing_key == author)
            .map(|t| (t.tombstone.post_id, t.tombstone.author_signing_key))
            .collect();
        if author_orphans.len() > BOARD_MAX_ORPHAN_TOMBSTONES_PER_AUTHOR {
            let drop_n = author_orphans.len() - BOARD_MAX_ORPHAN_TOMBSTONES_PER_AUTHOR;
            let victims: HashSet<_> = author_orphans.into_iter().take(drop_n).collect();
            self.tombstones.retain(|t| {
                !(t.is_orphan
                    && victims.contains(&(t.tombstone.post_id, t.tombstone.author_signing_key)))
            });
        }

        let all_orphans: Vec<([u8; BOARD_POST_ID_LEN], [u8; BOARD_SIGNING_KEY_LEN])> = self
            .tombstones
            .iter()
            .filter(|t| t.is_orphan)
            .map(|t| (t.tombstone.post_id, t.tombstone.author_signing_key))
            .collect();
        if all_orphans.len() > BOARD_MAX_ORPHAN_TOMBSTONES {
            let drop_n = all_orphans.len() - BOARD_MAX_ORPHAN_TOMBSTONES;
            let victims: HashSet<_> = all_orphans.into_iter().take(drop_n).collect();
            self.tombstones.retain(|t| {
                !(t.is_orphan
                    && victims.contains(&(t.tombstone.post_id, t.tombstone.author_signing_key)))
            });
        }
    }

    fn enforce_total_tombstone_caps(&mut self, author: [u8; BOARD_SIGNING_KEY_LEN]) {
        let author_all: Vec<([u8; BOARD_POST_ID_LEN], [u8; BOARD_SIGNING_KEY_LEN])> = self
            .tombstones
            .iter()
            .filter(|t| t.tombstone.author_signing_key == author)
            .map(|t| (t.tombstone.post_id, t.tombstone.author_signing_key))
            .collect();
        if author_all.len() > BOARD_MAX_TOMBSTONES_PER_AUTHOR {
            let drop_n = author_all.len() - BOARD_MAX_TOMBSTONES_PER_AUTHOR;
            let victims: HashSet<_> = author_all.into_iter().take(drop_n).collect();
            self.tombstones.retain(|t| {
                !victims.contains(&(t.tombstone.post_id, t.tombstone.author_signing_key))
            });
        }

        if self.tombstones.len() > BOARD_MAX_TOMBSTONES {
            let drop_n = self.tombstones.len() - BOARD_MAX_TOMBSTONES;
            self.tombstones.drain(0..drop_n);
        }
    }
}

/// Checks receive-time freshness and clock-skew sanity for a board post.
pub const fn board_post_timestamps_acceptable(
    created_at_ms: u64,
    expires_at_ms: u64,
    now_ms: u64,
) -> bool {
    if expires_at_ms <= now_ms || expires_at_ms <= created_at_ms {
        return false;
    }
    if expires_at_ms - created_at_ms > BOARD_MAX_LIFETIME_MS {
        return false;
    }
    let max_created = now_ms.saturating_add(BOARD_CLOCK_SKEW_MS);
    let max_expires = now_ms
        .saturating_add(BOARD_MAX_LIFETIME_MS)
        .saturating_add(BOARD_CLOCK_SKEW_MS);
    created_at_ms <= max_created && expires_at_ms <= max_expires
}

/// Bounds tombstone retention by both claimed `deleted_at_ms + 7d` and `now_ms + 7d + 1h`.
pub const fn board_tombstone_max_retain_ms(deleted_at_ms: u64, now_ms: u64) -> u64 {
    let claimed = deleted_at_ms.saturating_add(BOARD_ORPHAN_TOMBSTONE_LIFETIME_MS);
    let receive_cap = now_ms
        .saturating_add(BOARD_ORPHAN_TOMBSTONE_LIFETIME_MS)
        .saturating_add(BOARD_CLOCK_SKEW_MS);
    if claimed < receive_cap {
        claimed
    } else {
        receive_cap
    }
}

// ---------------------------------------------------------------------------
// Unified Notices (Mesh Board + Nostr Location Notes Merge & Dedup)
// ---------------------------------------------------------------------------

/// Normalized Nostr location note input for `merge_unified_notices`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedNoticeNostrNote {
    pub id: String,
    pub pubkey: String,
    pub geohash: String,
    pub content: String,
    pub nickname: Option<String>,
    pub created_at_secs: i64,
    pub is_urgent: bool,
    pub expires_at_secs: Option<i64>,
    pub pow_difficulty: u8,
    pub is_teleported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnifiedNoticeSource {
    Board { post_id_hex: String },
    Nostr { event_id: String },
}

/// One merged notice row sorted urgent-first, then newest-first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedNoticeItem {
    pub id: String,
    pub author: String,
    pub author_suffix: String,
    pub author_color_seed: String,
    pub content: String,
    pub created_at_ms: u64,
    pub is_urgent: bool,
    pub expires_at_ms: Option<u64>,
    pub pow_difficulty: u8,
    pub is_teleported: bool,
    pub source: UnifiedNoticeSource,
}

fn normalized_notice_nickname(raw: Option<&str>) -> &str {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s,
        None => "anon",
    }
}

fn post_author_hex_and_suffix(key: &[u8; BOARD_SIGNING_KEY_LEN]) -> (String, String) {
    let hex_str = hex::encode(key);
    let suffix = hex_str[hex_str.len().saturating_sub(4)..].to_owned();
    (hex_str, suffix)
}

/// Returns `true` iff `note` looks like the Nostr-bridged copy of `post`
/// (exact geohash, identical content & normalized nickname, within 15 minutes).
pub fn is_bridged_board_copy(post: &BoardPostPacket, note: &UnifiedNoticeNostrNote) -> bool {
    let post_nick = normalized_notice_nickname(Some(&post.author_nickname));
    let note_nick = normalized_notice_nickname(note.nickname.as_deref());
    if post.geohash != note.geohash || post.content != note.content || post_nick != note_nick {
        return false;
    }
    let post_secs = i128::from(post.created_at_ms / 1000);
    let note_secs = i128::from(note.created_at_secs);
    post_secs.abs_diff(note_secs) <= u128::from(UNIFIED_NOTICE_BRIDGE_DEDUPE_WINDOW_SECS)
}

/// Finds the Nostr event ID of the bridged copy of `post` in `own_notes` for merged deletion
/// (requires exact whole-second NIP-40 expiry match in addition to `is_bridged_board_copy`).
pub fn find_bridged_copy_note_id(
    post: &BoardPostPacket,
    own_notes: &[UnifiedNoticeNostrNote],
) -> Option<String> {
    let expected_expiry = i64::try_from(post.expires_at_ms / 1000).ok()?;
    own_notes
        .iter()
        .find(|note| {
            note.expires_at_secs == Some(expected_expiry) && is_bridged_board_copy(post, note)
        })
        .map(|n| n.id.clone())
}

/// Merges mesh board posts and Nostr location notes into one deduplicated list,
/// urgent-first then newest-first (board copy wins over bridged Nostr copy).
pub fn merge_unified_notices(
    posts: &[BoardPostPacket],
    notes: &[UnifiedNoticeNostrNote],
    now_ms: Option<u64>,
) -> Vec<UnifiedNoticeItem> {
    let live_posts: Vec<&BoardPostPacket> = match now_ms {
        Some(now) => posts
            .iter()
            .filter(|p| p.expires_at_ms == 0 || p.expires_at_ms > now)
            .collect(),
        None => posts.iter().collect(),
    };
    let live_notes: Vec<&UnifiedNoticeNostrNote> = match now_ms {
        Some(now) => {
            let now_secs = (now / 1000) as i64;
            notes
                .iter()
                .filter(|n| n.expires_at_secs.is_none_or(|exp| exp > now_secs))
                .collect()
        }
        None => notes.iter().collect(),
    };

    let mut items = Vec::with_capacity(live_posts.len() + live_notes.len());
    let mut post_times_by_key: HashMap<(&str, &str, &str), Vec<i128>> =
        HashMap::with_capacity(live_posts.len());

    for post in &live_posts {
        let id = hex::encode(post.post_id);
        let author = normalized_notice_nickname(Some(&post.author_nickname)).to_owned();
        let (seed, suffix) = post_author_hex_and_suffix(&post.author_signing_key);
        post_times_by_key
            .entry((
                post.geohash.as_str(),
                post.content.as_str(),
                normalized_notice_nickname(Some(&post.author_nickname)),
            ))
            .or_default()
            .push(i128::from(post.created_at_ms / 1000));
        items.push(UnifiedNoticeItem {
            id: id.clone(),
            author,
            author_suffix: suffix,
            author_color_seed: seed,
            content: post.content.clone(),
            created_at_ms: post.created_at_ms,
            is_urgent: post.is_urgent(),
            expires_at_ms: (post.expires_at_ms > 0).then_some(post.expires_at_ms),
            pow_difficulty: 0,
            is_teleported: false,
            source: UnifiedNoticeSource::Board { post_id_hex: id },
        });
    }

    for note in &live_notes {
        let nick = normalized_notice_nickname(note.nickname.as_deref());
        let note_secs = i128::from(note.created_at_secs);
        let is_bridged = post_times_by_key
            .get(&(note.geohash.as_str(), note.content.as_str(), nick))
            .is_some_and(|times| {
                times.iter().any(|&t| {
                    t.abs_diff(note_secs) <= u128::from(UNIFIED_NOTICE_BRIDGE_DEDUPE_WINDOW_SECS)
                })
            });
        if is_bridged {
            continue;
        }
        let suffix_start = note
            .pubkey
            .char_indices()
            .rev()
            .nth(3)
            .map_or(0, |(idx, _)| idx);
        let suffix = note.pubkey[suffix_start..].to_owned();
        let created_ms = u64::try_from(note.created_at_secs.max(0))
            .unwrap_or(0)
            .saturating_mul(1000);
        let expires_ms = note
            .expires_at_secs
            .and_then(|e| u64::try_from(e).ok().map(|s| s.saturating_mul(1000)));
        items.push(UnifiedNoticeItem {
            id: note.id.clone(),
            author: nick.to_owned(),
            author_suffix: suffix,
            author_color_seed: note.pubkey.clone(),
            content: note.content.clone(),
            created_at_ms: created_ms,
            is_urgent: note.is_urgent,
            expires_at_ms: expires_ms,
            pow_difficulty: note.pow_difficulty,
            is_teleported: note.is_teleported,
            source: UnifiedNoticeSource::Nostr {
                event_id: note.id.clone(),
            },
        });
    }

    bitchat_wire::compact_sort_unstable_by(&mut items, |a, b| {
        b.is_urgent
            .cmp(&a.is_urgent)
            .then_with(|| b.created_at_ms.cmp(&a.created_at_ms))
            .then_with(|| a.id.cmp(&b.id))
    });
    items
}

// ---------------------------------------------------------------------------
// Board Alerts State Machine (Unseen Pins + 4s Urgent Alert Collapsing)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoardUrgentAlert {
    Single {
        geohash: String,
        author: String,
        content_preview: String,
    },
    Collapsed {
        geohash: String,
        count: u32,
    },
}

/// Sans-I/O unseen-pin badge tracker and 4-second urgent-alert coalescer matching iOS `BoardAlertsModel`.
#[derive(Debug, Default, Clone)]
pub struct BoardAlertsState {
    unseen_post_scopes: HashMap<String, String>,
    handled_post_ids: HashSet<String>,
    pending_urgent: HashMap<String, Vec<BoardPostPacket>>,
    flush_deadline_ms: Option<u64>,
}

impl BoardAlertsState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn unseen_count(&self, geohash: &str) -> usize {
        self.unseen_post_scopes
            .values()
            .filter(|s| s.as_str() == geohash)
            .count()
    }

    pub fn mark_seen(&mut self, scopes: &[String]) {
        let scope_set: HashSet<&str> = scopes.iter().map(String::as_str).collect();
        self.unseen_post_scopes
            .retain(|_, scope| !scope_set.contains(scope.as_str()));
    }

    pub fn next_flush_deadline_ms(&self) -> Option<u64> {
        self.flush_deadline_ms
    }

    /// Handles a newly accepted board post arrival. Returns the flush deadline in ms if an urgent
    /// alert flush should now be scheduled.
    pub fn handle_arrival(
        &mut self,
        post: BoardPostPacket,
        is_own_post: bool,
        now_ms: u64,
    ) -> Option<u64> {
        let post_id_hex = hex::encode(post.post_id);
        if !self.handled_post_ids.insert(post_id_hex.clone()) {
            return None;
        }
        if is_own_post {
            return None;
        }

        self.unseen_post_scopes
            .insert(post_id_hex, post.geohash.clone());

        if !post.is_urgent()
            || now_ms.saturating_sub(post.created_at_ms) > BOARD_ALERT_INLINE_RECENCY_MS
        {
            return None;
        }

        self.pending_urgent
            .entry(post.geohash.clone())
            .or_default()
            .push(post);
        if self.flush_deadline_ms.is_none() {
            let deadline = now_ms.saturating_add(BOARD_ALERT_COLLAPSE_DELAY_MS);
            self.flush_deadline_ms = Some(deadline);
            Some(deadline)
        } else {
            None
        }
    }

    /// Flushes all pending urgent alerts into per-scope `Single` or `Collapsed` alerts.
    pub fn flush_pending_urgent(&mut self) -> Vec<BoardUrgentAlert> {
        self.flush_deadline_ms = None;
        let pending = std::mem::take(&mut self.pending_urgent);
        let mut scopes: Vec<(String, Vec<BoardPostPacket>)> = pending.into_iter().collect();
        bitchat_wire::compact_sort_unstable_by(&mut scopes, |a, b| a.0.cmp(&b.0));

        let mut out = Vec::with_capacity(scopes.len());
        for (geohash, posts) in scopes {
            if posts.len() == 1 {
                let first = &posts[0];
                let author = normalized_notice_nickname(Some(&first.author_nickname)).to_owned();
                out.push(BoardUrgentAlert::Single {
                    geohash,
                    author,
                    content_preview: truncate_alert_content(&first.content),
                });
            } else if !posts.is_empty() {
                out.push(BoardUrgentAlert::Collapsed {
                    geohash,
                    count: posts.len() as u32,
                });
            }
        }
        out
    }

    pub fn reset(&mut self) {
        self.unseen_post_scopes.clear();
        self.handled_post_ids.clear();
        self.pending_urgent.clear();
        self.flush_deadline_ms = None;
    }
}

fn truncate_alert_content(content: &str) -> String {
    let mut chars = content.chars();
    let prefix: String = chars.by_ref().take(BOARD_ALERT_CONTENT_MAX_CHARS).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitchat_wire::{BOARD_URGENT_FLAG, BROADCAST_RECIPIENT_ID};

    fn make_post(
        id_byte: u8,
        author_byte: u8,
        created: u64,
        expires: u64,
        urgent: bool,
    ) -> (BoardPostPacket, BitchatPacket, Vec<u8>) {
        let post = BoardPostPacket {
            post_id: [id_byte; 16],
            geohash: "9q8yy".to_string(),
            content: format!("Notice #{id_byte}"),
            author_signing_key: [author_byte; 32],
            author_nickname: "alice".to_string(),
            created_at_ms: created,
            expires_at_ms: expires,
            flags: if urgent { BOARD_URGENT_FLAG } else { 0 },
            signature: [0xAB; 64],
        };
        let payload = BoardWire::Post(post.clone()).encode().unwrap();
        let pkt = BitchatPacket {
            version: 1,
            packet_type: MessageType::BoardPost.as_u8(),
            sender_id: [author_byte; 8].to_vec(),
            recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
            timestamp: created,
            payload,
            signature: None,
            ttl: 6,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };
        let raw = bitchat_wire::encode(&pkt, false).unwrap();
        (post, pkt, raw)
    }

    #[test]
    fn board_store_enforces_author_caps_tombstones_and_skew() {
        let now = 1_760_000_000_000u64;
        let mut store = BoardStore::new();

        // Future-skewed post (> +1h) rejected.
        let (future, fpkt, fraw) = make_post(
            1,
            0x10,
            now + BOARD_CLOCK_SKEW_MS + 1,
            now + BOARD_CLOCK_SKEW_MS + 10_000,
            false,
        );
        assert_eq!(
            store
                .ingest_verified(BoardWire::Post(future), fpkt, fraw, now)
                .0,
            BoardIngestResult::Rejected
        );

        // Per-author cap (5): inserting 6 evicts the oldest created_at_ms.
        for i in 1u8..=6 {
            let (p, pkt, raw) = make_post(
                i,
                0x10,
                now - (10 - u64::from(i)) * 1_000,
                now + 3_600_000,
                false,
            );
            let (res, _) = store.ingest_verified(BoardWire::Post(p), pkt, raw, now);
            assert_eq!(res, BoardIngestResult::Accepted);
        }
        assert_eq!(store.post_count(), BOARD_MAX_POSTS_PER_AUTHOR);
        let posts = store.posts_for_geohash("9q8yy", now);
        assert!(posts.iter().all(|p| p.post_id != [1u8; 16]));

        // Wrong-author tombstone is rejected.
        let bad_tomb = BoardTombstonePacket {
            post_id: [2u8; 16],
            author_signing_key: [0x99; 32],
            deleted_at_ms: now,
            signature: [0xCD; 64],
        };
        let bad_pkt = BitchatPacket {
            version: 1,
            packet_type: MessageType::BoardPost.as_u8(),
            sender_id: [0x99; 8].to_vec(),
            recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
            timestamp: now,
            payload: BoardWire::Tombstone(bad_tomb.clone()).encode().unwrap(),
            signature: None,
            ttl: 6,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };
        let bad_raw = bitchat_wire::encode(&bad_pkt, false).unwrap();
        assert_eq!(
            store
                .ingest_verified(BoardWire::Tombstone(bad_tomb), bad_pkt, bad_raw, now)
                .0,
            BoardIngestResult::Rejected
        );

        // Author tombstone deletes the post and suppresses re-ingest.
        let good_tomb = BoardTombstonePacket {
            post_id: [2u8; 16],
            author_signing_key: [0x10; 32],
            deleted_at_ms: now,
            signature: [0xCD; 64],
        };
        let good_pkt = BitchatPacket {
            version: 1,
            packet_type: MessageType::BoardPost.as_u8(),
            sender_id: [0x10; 8].to_vec(),
            recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
            timestamp: now,
            payload: BoardWire::Tombstone(good_tomb.clone()).encode().unwrap(),
            signature: None,
            ttl: 6,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };
        let good_raw = bitchat_wire::encode(&good_pkt, false).unwrap();
        assert_eq!(
            store
                .ingest_verified(BoardWire::Tombstone(good_tomb), good_pkt, good_raw, now)
                .0,
            BoardIngestResult::Accepted
        );
        assert_eq!(store.post_count(), 4);
        let (re_post, re_pkt, re_raw) = make_post(2, 0x10, now - 8_000, now + 3_600_000, false);
        assert_eq!(
            store
                .ingest_verified(BoardWire::Post(re_post), re_pkt, re_raw, now)
                .0,
            BoardIngestResult::Rejected
        );
    }

    #[test]
    fn unified_notices_dedupes_bridged_copy_and_sorts_urgent_first() {
        let now_ms = 1_760_000_000_000u64;
        let (post, _, _) = make_post(1, 0x10, now_ms - 60_000, now_ms + 3_600_000, true);
        let bridged = UnifiedNoticeNostrNote {
            id: "ev_bridged".to_string(),
            pubkey: "a".repeat(64),
            geohash: "9q8yy".to_string(),
            content: post.content.clone(),
            nickname: Some(" alice ".to_string()),
            created_at_secs: ((now_ms - 30_000) / 1000) as i64,
            is_urgent: false,
            expires_at_secs: Some((post.expires_at_ms / 1000) as i64),
            pow_difficulty: 0,
            is_teleported: false,
        };
        let other = UnifiedNoticeNostrNote {
            id: "ev_other".to_string(),
            pubkey: "b".repeat(64),
            geohash: "9q8yy".to_string(),
            content: "Separate note".to_string(),
            nickname: Some("bob".to_string()),
            created_at_secs: (now_ms / 1000) as i64,
            is_urgent: false,
            expires_at_secs: None,
            pow_difficulty: 16,
            is_teleported: false,
        };
        assert_eq!(
            find_bridged_copy_note_id(&post, &[bridged.clone(), other.clone()]),
            Some("ev_bridged".to_string())
        );

        let merged = merge_unified_notices(&[post], &[bridged, other], Some(now_ms));
        assert_eq!(merged.len(), 2);
        assert!(merged[0].is_urgent);
        assert_eq!(merged[1].id, "ev_other");
    }

    #[test]
    fn board_alerts_collapses_multiple_recent_urgent_arrivals() {
        let now_ms = 1_760_000_000_000u64;
        let mut alerts = BoardAlertsState::new();
        let (p1, _, _) = make_post(1, 0x10, now_ms - 1_000, now_ms + 3_600_000, true);
        let (p2, _, _) = make_post(2, 0x20, now_ms - 500, now_ms + 3_600_000, true);
        assert_eq!(
            alerts.handle_arrival(p1, false, now_ms),
            Some(now_ms + BOARD_ALERT_COLLAPSE_DELAY_MS)
        );
        assert_eq!(alerts.handle_arrival(p2, false, now_ms + 100), None);
        assert_eq!(alerts.unseen_count("9q8yy"), 2);

        let flushed = alerts.flush_pending_urgent();
        assert_eq!(
            flushed,
            vec![BoardUrgentAlert::Collapsed {
                geohash: "9q8yy".to_string(),
                count: 2
            }]
        );
        alerts.mark_seen(&["9q8yy".to_string()]);
        assert_eq!(alerts.unseen_count("9q8yy"), 0);
    }

    #[test]
    fn a_note_with_a_non_ascii_pubkey_does_not_panic() {
        for pubkey in ["\u{e9}\u{e9}\u{e9}", "ab\u{1f600}cde", "", "0123456789"] {
            let note = UnifiedNoticeNostrNote {
                id: "n".into(),
                pubkey: pubkey.into(),
                geohash: "9q8yy".into(),
                content: "hi".into(),
                nickname: None,
                created_at_secs: 1,
                is_urgent: false,
                expires_at_secs: None,
                pow_difficulty: 0,
                is_teleported: false,
            };
            assert_eq!(merge_unified_notices(&[], &[note], None).len(), 1);
        }
    }
}
