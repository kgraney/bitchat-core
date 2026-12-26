//! Cross-platform peer projection, silent cross-identity block cascade, and bounded geohash
//! participant / chat-activity trackers matching iOS `UnifiedPeerService`,
//! `GeohashParticipantTracker`, and `GeohashChatActivityTracker`.

use std::collections::HashMap;

use bitchat_wire::compact_sort_unstable_by;

// ---------------------------------------------------------------------------
// 1. 3-Source Unified Peer Projection & Silent Cross-Identity Block Cascade
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedPeerMeshSource {
    pub peer_id_short: String,
    pub noise_public_key_hex: Option<String>,
    pub nickname: String,
    pub is_connected: bool,
    pub is_reachable: bool,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedPeerFavoriteSource {
    pub noise_public_key_hex: String,
    pub nickname: String,
    pub nostr_pubkey_hex: Option<String>,
    pub is_favorite: bool,
    pub they_favorited_us: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedPeerIdentitySource {
    pub fingerprint: String,
    pub noise_public_key_hex: Option<String>,
    pub nickname: String,
    pub is_verified: bool,
    pub is_blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedPeerProjection {
    pub canonical_key: String,
    pub peer_id_short: Option<String>,
    pub noise_public_key_hex: Option<String>,
    pub nostr_pubkey_hex: Option<String>,
    pub nickname: String,
    pub is_connected: bool,
    pub is_reachable: bool,
    pub is_favorite: bool,
    pub is_mutual_favorite: bool,
    pub is_verified: bool,
    pub is_blocked: bool,
    pub last_seen_ms: u64,
}

/// Projects live mesh peers, favorites, and persisted cryptographic identities into a single
/// deduplicated peer list ordered: connected > reachable > mutual favorite > favorite > nickname.
pub fn project_unified_peers(
    mesh_peers: &[UnifiedPeerMeshSource],
    favorites: &[UnifiedPeerFavoriteSource],
    identities: &[UnifiedPeerIdentitySource],
) -> Vec<UnifiedPeerProjection> {
    let mut by_key: HashMap<String, UnifiedPeerProjection> = HashMap::new();

    for m in mesh_peers {
        let key = m
            .noise_public_key_hex
            .as_deref()
            .filter(|k| !k.is_empty())
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| m.peer_id_short.to_ascii_lowercase());
        by_key.insert(
            key.clone(),
            UnifiedPeerProjection {
                canonical_key: key,
                peer_id_short: Some(m.peer_id_short.to_ascii_lowercase()),
                noise_public_key_hex: m
                    .noise_public_key_hex
                    .as_deref()
                    .map(str::to_ascii_lowercase),
                nostr_pubkey_hex: None,
                nickname: m.nickname.clone(),
                is_connected: m.is_connected,
                is_reachable: m.is_reachable,
                is_favorite: false,
                is_mutual_favorite: false,
                is_verified: false,
                is_blocked: false,
                last_seen_ms: m.last_seen_ms,
            },
        );
    }

    for f in favorites {
        let key = f.noise_public_key_hex.to_ascii_lowercase();
        let entry = by_key
            .entry(key.clone())
            .or_insert_with(|| UnifiedPeerProjection {
                canonical_key: key.clone(),
                peer_id_short: None,
                noise_public_key_hex: Some(key),
                nostr_pubkey_hex: None,
                nickname: f.nickname.clone(),
                is_connected: false,
                is_reachable: false,
                is_favorite: false,
                is_mutual_favorite: false,
                is_verified: false,
                is_blocked: false,
                last_seen_ms: 0,
            });
        entry.is_favorite = f.is_favorite;
        entry.is_mutual_favorite = f.is_favorite && f.they_favorited_us;
        if entry.nostr_pubkey_hex.is_none() {
            entry.nostr_pubkey_hex = f.nostr_pubkey_hex.as_deref().map(str::to_ascii_lowercase);
        }
        if entry.nickname.trim().is_empty() && !f.nickname.trim().is_empty() {
            entry.nickname = f.nickname.clone();
        }
    }

    for id in identities {
        let key = id
            .noise_public_key_hex
            .as_deref()
            .filter(|k| !k.is_empty())
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| id.fingerprint.to_ascii_lowercase());
        let entry = by_key
            .entry(key.clone())
            .or_insert_with(|| UnifiedPeerProjection {
                canonical_key: key,
                peer_id_short: None,
                noise_public_key_hex: id
                    .noise_public_key_hex
                    .as_deref()
                    .map(str::to_ascii_lowercase),
                nostr_pubkey_hex: None,
                nickname: id.nickname.clone(),
                is_connected: false,
                is_reachable: false,
                is_favorite: false,
                is_mutual_favorite: false,
                is_verified: false,
                is_blocked: false,
                last_seen_ms: 0,
            });
        entry.is_verified |= id.is_verified;
        entry.is_blocked |= id.is_blocked;
        if entry.nickname.trim().is_empty() && !id.nickname.trim().is_empty() {
            entry.nickname = id.nickname.clone();
        }
    }

    let mut out: Vec<UnifiedPeerProjection> = by_key.into_values().collect();
    compact_sort_unstable_by(&mut out, |a, b| {
        b.is_connected
            .cmp(&a.is_connected)
            .then_with(|| b.is_reachable.cmp(&a.is_reachable))
            .then_with(|| b.is_mutual_favorite.cmp(&a.is_mutual_favorite))
            .then_with(|| b.is_favorite.cmp(&a.is_favorite))
            .then_with(|| {
                a.nickname
                    .to_ascii_lowercase()
                    .cmp(&b.nickname.to_ascii_lowercase())
            })
            .then_with(|| a.canonical_key.cmp(&b.canonical_key))
    });
    out
}

/// Ordered side-effect plan for silently blocking a mesh/crypto peer across all linked identities:
/// 1. Persist cryptographic identity + nickname FIRST (so unblocking/audit retains label).
/// 2. Cascade block to every associated Nostr pubkey (favorites + route store).
/// 3. Clear local favorite & route records WITHOUT ever transmitting `[UNFAVORITED]`!
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SilentCrossIdentityBlockPlan {
    pub persist_fingerprint: String,
    pub persist_nickname: String,
    pub clear_favorite_noise_key: Option<String>,
    pub clear_route_noise_key: Option<String>,
    pub block_nostr_pubkeys: Vec<String>,
    pub send_unfavorited_notification: bool,
}

pub fn plan_silent_cross_identity_block(
    fingerprint: &str,
    nickname: &str,
    noise_public_key_hex: Option<&str>,
    associated_nostr_pubkeys: &[String],
) -> SilentCrossIdentityBlockPlan {
    let mut nostr_set = Vec::new();
    for pk in associated_nostr_pubkeys {
        let norm = pk.trim().to_ascii_lowercase();
        if !norm.is_empty() && !nostr_set.contains(&norm) {
            nostr_set.push(norm);
        }
    }
    compact_sort_unstable_by(&mut nostr_set, String::cmp);
    let norm_noise = noise_public_key_hex
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    SilentCrossIdentityBlockPlan {
        persist_fingerprint: fingerprint.trim().to_ascii_lowercase(),
        persist_nickname: nickname.trim().to_owned(),
        clear_favorite_noise_key: norm_noise.clone(),
        clear_route_noise_key: norm_noise,
        block_nostr_pubkeys: nostr_set,
        send_unfavorited_notification: false, // NEVER tip off a blocked peer!
    }
}

/// Safe unblock reference-counting check: returns the subset of `candidate_nostr_pubkeys` that
/// are NOT still referenced by any other currently blocked cryptographic identity.
pub fn nostr_pubkeys_safe_to_unblock(
    candidate_nostr_pubkeys: &[String],
    still_blocked_peer_nostr_pubkeys: &[String],
) -> Vec<String> {
    let blocked_refs: Vec<String> = still_blocked_peer_nostr_pubkeys
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    let mut out = Vec::new();
    for pk in candidate_nostr_pubkeys {
        let norm = pk.trim().to_ascii_lowercase();
        if !norm.is_empty() && !blocked_refs.contains(&norm) && !out.contains(&norm) {
            out.push(norm);
        }
    }
    compact_sort_unstable_by(&mut out, String::cmp);
    out
}

// ---------------------------------------------------------------------------
// 2. GeohashParticipantTracker (1337 cap, 300s TTL)
// ---------------------------------------------------------------------------

pub const GEOHASH_PARTICIPANT_CAP: usize = 1_337;
pub const GEOHASH_PARTICIPANT_TTL_MS: u64 = 300_000; // 5 minutes

#[derive(Debug, Clone, Default)]
pub struct GeohashParticipantTracker {
    /// `geohash -> (pubkey_hex -> last_seen_ms)`
    by_geohash: HashMap<String, HashMap<String, u64>>,
}

impl GeohashParticipantTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_activity(&mut self, geohash: &str, pubkey_hex: &str, now_ms: u64) {
        let gh = geohash.trim().to_ascii_lowercase();
        let pk = pubkey_hex.trim().to_ascii_lowercase();
        if gh.is_empty() || pk.is_empty() {
            return;
        }
        let table = self.by_geohash.entry(gh).or_default();
        table.retain(|_, ts| {
            if *ts > now_ms {
                *ts = now_ms;
            }
            now_ms.saturating_sub(*ts) < GEOHASH_PARTICIPANT_TTL_MS
        });
        table.insert(pk, now_ms);
        while table.len() > GEOHASH_PARTICIPANT_CAP {
            let victim = table
                .iter()
                .min_by_key(|(k, &ts)| (ts, k.as_str()))
                .map(|(k, _)| k.clone());
            let Some(v) = victim else { break };
            table.remove(&v);
        }
    }

    pub fn active_count(&mut self, geohash: &str, now_ms: u64) -> usize {
        let gh = geohash.trim().to_ascii_lowercase();
        let Some(table) = self.by_geohash.get_mut(&gh) else {
            return 0;
        };
        table.retain(|_, ts| {
            if *ts > now_ms {
                *ts = now_ms;
            }
            now_ms.saturating_sub(*ts) < GEOHASH_PARTICIPANT_TTL_MS
        });
        table.len()
    }

    pub fn sweep(&mut self, now_ms: u64) {
        self.by_geohash.retain(|_, table| {
            table.retain(|_, ts| {
                if *ts > now_ms {
                    *ts = now_ms;
                }
                now_ms.saturating_sub(*ts) < GEOHASH_PARTICIPANT_TTL_MS
            });
            !table.is_empty()
        });
    }

    pub fn clear(&mut self) {
        self.by_geohash.clear();
    }
}

// ---------------------------------------------------------------------------
// 3. GeohashChatActivityTracker (900s TTL, stale sweep, count + precision tie-break)
// ---------------------------------------------------------------------------

pub const GEOHASH_CHAT_ACTIVITY_TTL_MS: u64 = 900_000; // 15 minutes

#[derive(Debug, Clone, Default)]
pub struct GeohashChatActivityTracker {
    /// `geohash -> (author_pubkey -> last_chat_ms)`
    by_geohash: HashMap<String, HashMap<String, u64>>,
}

impl GeohashChatActivityTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_chat(&mut self, geohash: &str, author_pubkey: &str, now_ms: u64) {
        const MAX_TRACKED_CHAT_GEOHASHES: usize = 128;
        let gh = geohash.trim().to_ascii_lowercase();
        let pk = author_pubkey.trim().to_ascii_lowercase();
        if gh.is_empty() || pk.is_empty() {
            return;
        }
        if !self.by_geohash.contains_key(&gh) && self.by_geohash.len() >= MAX_TRACKED_CHAT_GEOHASHES
        {
            self.sweep(now_ms);
            while self.by_geohash.len() >= MAX_TRACKED_CHAT_GEOHASHES {
                let oldest_gh = self
                    .by_geohash
                    .iter()
                    .min_by_key(|(k, table)| {
                        (table.values().copied().max().unwrap_or(0), k.as_str())
                    })
                    .map(|(k, _)| k.clone());
                let Some(v) = oldest_gh else { break };
                self.by_geohash.remove(&v);
            }
        }
        let table = self.by_geohash.entry(gh).or_default();
        table.retain(|_, ts| {
            if *ts > now_ms {
                *ts = now_ms;
            }
            now_ms.saturating_sub(*ts) < GEOHASH_CHAT_ACTIVITY_TTL_MS
        });
        table.insert(pk, now_ms);
        while table.len() > GEOHASH_PARTICIPANT_CAP {
            let victim = table
                .iter()
                .min_by_key(|(k, &ts)| (ts, k.as_str()))
                .map(|(k, _)| k.clone());
            let Some(v) = victim else { break };
            table.remove(&v);
        }
    }

    pub fn sweep(&mut self, now_ms: u64) {
        self.by_geohash.retain(|_, table| {
            table.retain(|_, ts| {
                if *ts > now_ms {
                    *ts = now_ms;
                }
                now_ms.saturating_sub(*ts) < GEOHASH_CHAT_ACTIVITY_TTL_MS
            });
            !table.is_empty()
        });
    }

    pub fn active_authors(&mut self, geohash: &str, now_ms: u64) -> usize {
        self.sweep(now_ms);
        self.by_geohash
            .get(&geohash.trim().to_ascii_lowercase())
            .map_or(0, HashMap::len)
    }

    /// Selects the most active geohash among `candidates` at `now_ms`, ranking by:
    /// 1. Highest active unique author count (within 15m TTL)
    /// 2. Highest geohash precision (`geohash.len()`) tie-break
    /// 3. Lexical geohash ascending
    pub fn most_active_geohash(&mut self, candidates: &[String], now_ms: u64) -> Option<String> {
        self.sweep(now_ms);
        let mut best: Option<(usize, usize, String)> = None;
        for raw in candidates {
            let gh = raw.trim().to_ascii_lowercase();
            let count = self.by_geohash.get(&gh).map_or(0, HashMap::len);
            if count == 0 {
                continue;
            }
            let prec = gh.len();
            let better = match &best {
                None => true,
                Some((bc, bp, bgh)) => {
                    count > *bc || (count == *bc && (prec > *bp || (prec == *bp && gh < *bgh)))
                }
            };
            if better {
                best = Some((count, prec, gh));
            }
        }
        best.map(|(_, _, gh)| gh)
    }

    pub fn clear(&mut self) {
        self.by_geohash.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_peer_projection_silent_block_and_geohash_trackers() {
        let projected = project_unified_peers(
            &[UnifiedPeerMeshSource {
                peer_id_short: "aabbccdd11223344".into(),
                noise_public_key_hex: Some("11".repeat(32)),
                nickname: "Alice".into(),
                is_connected: true,
                is_reachable: true,
                last_seen_ms: 100,
            }],
            &[UnifiedPeerFavoriteSource {
                noise_public_key_hex: "11".repeat(32),
                nickname: "AliceFav".into(),
                nostr_pubkey_hex: Some("22".repeat(32)),
                is_favorite: true,
                they_favorited_us: true,
            }],
            &[UnifiedPeerIdentitySource {
                fingerprint: "33".repeat(32),
                noise_public_key_hex: Some("11".repeat(32)),
                nickname: "AliceId".into(),
                is_verified: true,
                is_blocked: false,
            }],
        );
        assert_eq!(projected.len(), 1);
        assert!(projected[0].is_connected);
        assert!(projected[0].is_mutual_favorite);
        assert!(projected[0].is_verified);

        let block_plan = plan_silent_cross_identity_block(
            &"AA".repeat(32),
            "Mallory",
            Some(&"BB".repeat(32)),
            &["cc".repeat(32), "dd".repeat(32)],
        );
        assert!(!block_plan.send_unfavorited_notification);
        assert_eq!(block_plan.block_nostr_pubkeys.len(), 2);
        let safe_unblock =
            nostr_pubkeys_safe_to_unblock(&block_plan.block_nostr_pubkeys, &["cc".repeat(32)]);
        assert_eq!(safe_unblock, vec!["dd".repeat(32)]);

        let mut pt = GeohashParticipantTracker::new();
        pt.record_activity("9q8yy", "p1", 1_000);
        pt.record_activity("9q8yy", "p2", 1_500);
        assert_eq!(pt.active_count("9q8yy", 10_000), 2);
        assert_eq!(
            pt.active_count("9q8yy", 1_000 + GEOHASH_PARTICIPANT_TTL_MS),
            1
        );

        let mut ct = GeohashChatActivityTracker::new();
        ct.record_chat("9q8y", "a1", 1_000);
        ct.record_chat("9q8yy", "a2", 1_000);
        // Tie on count=1 -> higher precision ("9q8yy" len 5 > "9q8y" len 4) wins!
        assert_eq!(
            ct.most_active_geohash(&["9q8y".into(), "9q8yy".into()], 2_000)
                .as_deref(),
            Some("9q8yy")
        );
        // Expired after 900s -> None.
        assert_eq!(
            ct.most_active_geohash(
                &["9q8y".into(), "9q8yy".into()],
                1_000 + GEOHASH_CHAT_ACTIVITY_TTL_MS
            ),
            None
        );
    }
}
