//! Mesh peer registry, announce TOFU signing-key pinning, Noise `0x21` authenticated-state
//! supremacy, 6-hour historical verified-peer store, and announce-back response planning.
//!
//! Shared across Android (`PeerManager.kt`, `SecurityManager.kt`) and iOS
//! (`BLEPeerRegistry.swift`, `BLEAnnounceHandlingPolicy.swift`).

use std::collections::{HashMap, HashSet};

use bitchat_wire::PeerCapabilities;

use crate::sync_engine::{
    ANNOUNCE_MAX_CLOCK_SKEW_MS, HISTORICAL_ANNOUNCE_MAX_AGE_MS, STALE_PEER_TIMEOUT_MS,
};

/// Maximum historical offline verified peers retained for 6-hour gossip verification.
pub const MAX_HISTORICAL_PEERS: usize = 500;
/// Separate cap for unreferenced sync-learned historical peers (orphan flood protection).
pub const MAX_UNREFERENCED_HISTORICAL_PEERS: usize = 64;
/// Monotonic grace window (30 s) before an unreferenced sync-learned historical peer expires.
pub const UNREFERENCED_HISTORICAL_PEER_GRACE_MS: u64 = 30_000;
/// Maximum wall-clock age for historical verified peer announcements (6 hours).
pub const HISTORICAL_PEER_MAX_AGE_MS: u64 = HISTORICAL_ANNOUNCE_MAX_AGE_MS;
/// Legacy duplicate-nickname eviction threshold (10 seconds).
pub const LEGACY_DUPLICATE_NICKNAME_STALE_MS: u64 = 10_000;
/// Dynamic runtime capability bits (`GATEWAY | BRIDGE`) preserved from a matching verified
/// announce when Noise `0x21` peer state omits them.
pub const DYNAMIC_RUNTIME_CAPABILITY_MASK: u64 =
    PeerCapabilities::GATEWAY.raw_value() | PeerCapabilities::BRIDGE.raw_value();

/// Decision returned by [`evaluate_announce_trust`] (matching iOS `BLEAnnounceTrustPolicy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnnounceTrustDecision {
    Verified,
    RejectMissingSignature,
    RejectInvalidSignature,
    RejectNoiseKeyMismatch,
    RejectSigningKeyMismatch,
    RejectAuthenticatedSigningKeyMismatch,
}

impl AnnounceTrustDecision {
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Verified)
    }
}

/// Evaluates announce identity pinning and signature trust in strict precedence order:
///
/// 1. Existing Noise key mismatch -> `RejectNoiseKeyMismatch`
/// 2. Noise `0x21` authenticated Ed25519 key present:
///    - mismatch -> `RejectAuthenticatedSigningKeyMismatch`
///    - match -> authoritative (supersedes any stale/poisoned TOFU `existing_signing_key`)
/// 3. Otherwise (no Noise `0x21` authenticated key), TOFU pinned Ed25519 key mismatch -> `RejectSigningKeyMismatch`
/// 4. Missing packet signature -> `RejectMissingSignature`
/// 5. Invalid Ed25519 signature -> `RejectInvalidSignature`
/// 6. Otherwise -> `Verified`
pub fn evaluate_announce_trust(
    has_signature: bool,
    signature_valid: bool,
    existing_noise_key: Option<&[u8]>,
    announced_noise_key: &[u8],
    existing_signing_key: Option<&[u8]>,
    authenticated_signing_key: Option<&[u8]>,
    announced_signing_key: &[u8],
) -> AnnounceTrustDecision {
    if let Some(existing_noise) = existing_noise_key {
        if existing_noise != announced_noise_key {
            return AnnounceTrustDecision::RejectNoiseKeyMismatch;
        }
    }

    if let Some(auth_signing) = authenticated_signing_key {
        if auth_signing != announced_signing_key {
            return AnnounceTrustDecision::RejectAuthenticatedSigningKeyMismatch;
        }
    } else if let Some(existing_signing) = existing_signing_key {
        if existing_signing != announced_signing_key {
            return AnnounceTrustDecision::RejectSigningKeyMismatch;
        }
    }

    if !has_signature {
        return AnnounceTrustDecision::RejectMissingSignature;
    }

    if !signature_valid {
        return AnnounceTrustDecision::RejectInvalidSignature;
    }

    AnnounceTrustDecision::Verified
}

/// Action plan emitted upon accepting an inbound announce (matching iOS `BLEAnnounceResponsePolicy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnnounceResponsePlan {
    pub should_notify_peer_connected: bool,
    pub should_schedule_initial_sync: bool,
    pub should_send_announce_back: bool,
    pub should_schedule_afterglow: bool,
}

/// Computes reciprocal announce/sync/notification actions for a verified announce.
pub fn plan_announce_response(
    is_direct_announce: bool,
    is_new_peer: bool,
    is_reconnected_peer: bool,
    should_send_announce_back: bool,
) -> AnnounceResponsePlan {
    let should_notify_peer_connected = is_direct_announce && (is_new_peer || is_reconnected_peer);
    AnnounceResponsePlan {
        should_notify_peer_connected,
        should_schedule_initial_sync: should_notify_peer_connected,
        should_send_announce_back: should_send_announce_back || should_notify_peer_connected,
        should_schedule_afterglow: is_new_peer,
    }
}

/// Live or historical mesh peer record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshPeerRecord {
    pub peer_id: String,
    pub nickname: String,
    pub is_connected: bool,
    pub is_direct_connection: bool,
    pub noise_public_key: Option<Vec<u8>>,
    pub signing_public_key: Option<Vec<u8>>,
    pub is_verified_nickname: bool,
    pub last_seen_ms: u64,
    pub capabilities_raw: Option<u64>,
    pub has_verified_announcement: bool,
    pub verified_announcement_noise_public_key: Option<Vec<u8>>,
    pub bridge_geohash: Option<String>,
    pub verified_announcement_at_ms: u64,
    pub rssi: Option<i32>,
}

/// Result of updating a peer in [`MeshPeerRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerUpdateResult {
    pub is_new_verified_peer: bool,
    pub peer_list_changed: bool,
}

/// Result of updating a legacy unverified peer by nickname.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyPeerUpdateResult {
    pub is_first_announce: bool,
    pub evicted_stale_peer_ids: Vec<String>,
}

#[derive(Debug, Clone)]
struct HistoricalPeerEntry {
    record: MeshPeerRecord,
    announced_at_ms: u64,
    from_live_peer: bool,
    recorded_at_mono_ms: u64,
    insert_seq: u64,
}

/// Sans-I/O mesh peer registry managing live peers, Noise `0x21` authenticated-key pins,
/// TOFU announce pinning, monotonic verified-announce state, 180 s stale eviction, and
/// bounded 6-hour historical verified-peer retention with orphan FIFO eviction.
#[derive(Debug, Clone)]
pub struct MeshPeerRegistry {
    stale_peer_timeout_ms: u64,
    peers: HashMap<String, MeshPeerRecord>,
    authenticated_peers: HashSet<String>,
    historical_peers: HashMap<String, HistoricalPeerEntry>,
    announced_peers: HashSet<String>,
    announced_to_peers: HashSet<String>,
    historical_insert_seq: u64,
}

impl Default for MeshPeerRegistry {
    fn default() -> Self {
        Self::new(STALE_PEER_TIMEOUT_MS)
    }
}

impl MeshPeerRegistry {
    pub fn new(stale_peer_timeout_ms: u64) -> Self {
        Self {
            stale_peer_timeout_ms,
            peers: HashMap::new(),
            authenticated_peers: HashSet::new(),
            historical_peers: HashMap::new(),
            announced_peers: HashSet::new(),
            announced_to_peers: HashSet::new(),
            historical_insert_seq: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty() && self.historical_peers.is_empty()
    }

    pub fn is_peer_authenticated(&self, peer_id: &str) -> bool {
        self.authenticated_peers.contains(peer_id)
    }

    /// Evaluates [`evaluate_announce_trust`] for `peer_id` using the registry's live, Noise-`0x21`-
    /// authenticated, and non-expired historical key pins.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_announce_trust_for_peer(
        &mut self,
        peer_id: &str,
        has_signature: bool,
        signature_valid: bool,
        announced_noise_key: &[u8],
        announced_signing_key: &[u8],
        now_ms: u64,
        mono_now_ms: u64,
    ) -> AnnounceTrustDecision {
        // Expire stale historical entry before inspecting pins.
        let hist_record = self.get_historical_peer(peer_id, now_ms, mono_now_ms);
        let live = self.peers.get(peer_id);

        let existing_noise = live
            .and_then(|p| p.noise_public_key.as_deref())
            .or_else(|| {
                hist_record
                    .as_ref()
                    .and_then(|h| h.noise_public_key.as_deref())
            });

        let is_auth = self.authenticated_peers.contains(peer_id);
        let auth_signing = if is_auth {
            live.and_then(|p| p.signing_public_key.as_deref())
        } else {
            None
        };
        let existing_signing = live
            .and_then(|p| p.signing_public_key.as_deref())
            .or_else(|| {
                hist_record
                    .as_ref()
                    .and_then(|h| h.signing_public_key.as_deref())
            });

        evaluate_announce_trust(
            has_signature,
            signature_valid,
            existing_noise,
            announced_noise_key,
            existing_signing,
            auth_signing,
            announced_signing_key,
        )
    }

    /// Inserts or updates a peer from a verified announce or general peer refresh.
    ///
    /// Enforces monotonic verified-announcement timestamps (preventing out-of-order stale
    /// announces from reverting nickname, capabilities, or bridge geohash) and purges
    /// conflicting historical entries on verified announce.
    #[allow(clippy::too_many_arguments)]
    pub fn update_peer_info(
        &mut self,
        peer_id: &str,
        nickname: String,
        noise_public_key: Vec<u8>,
        signing_public_key: Vec<u8>,
        is_verified: bool,
        capabilities_raw: Option<u64>,
        has_verified_announcement: bool,
        verified_announcement_noise_public_key: Option<Vec<u8>>,
        bridge_geohash: Option<String>,
        verified_announcement_at_ms: u64,
        now_ms: u64,
    ) -> PeerUpdateResult {
        if peer_id == "unknown" || peer_id.is_empty() {
            return PeerUpdateResult {
                is_new_verified_peer: false,
                peer_list_changed: false,
            };
        }

        let existing = self.peers.get(peer_id).cloned();
        let is_new_peer = existing.is_none();
        let was_verified = existing.as_ref().is_some_and(|p| p.is_verified_nickname);

        let noise_key_changed = existing
            .as_ref()
            .is_some_and(|p| p.noise_public_key.as_deref() != Some(noise_public_key.as_slice()));
        let signing_key_changed = existing.as_ref().is_some_and(|p| {
            p.signing_public_key.as_deref() != Some(signing_public_key.as_slice())
        });

        let is_stale_verified = has_verified_announcement
            && existing
                .as_ref()
                .is_some_and(|p| p.has_verified_announcement)
            && !noise_key_changed
            && !signing_key_changed
            && verified_announcement_at_ms > 0
            && existing
                .as_ref()
                .is_some_and(|p| verified_announcement_at_ms < p.verified_announcement_at_ms);

        let (eff_nick, eff_caps, eff_bridge, eff_ann_at) = if is_stale_verified {
            let ex = existing.as_ref().unwrap();
            (
                ex.nickname.clone(),
                ex.capabilities_raw,
                ex.bridge_geohash.clone(),
                ex.verified_announcement_at_ms,
            )
        } else {
            // Preserve previously known/authenticated capabilities when an incoming update omits
            // `capabilities_raw` (`None`) for the same cryptographic identity.
            let preserved_caps =
                if capabilities_raw.is_none() && !noise_key_changed && !signing_key_changed {
                    existing.as_ref().and_then(|p| p.capabilities_raw)
                } else {
                    capabilities_raw
                };
            (
                nickname,
                preserved_caps,
                bridge_geohash,
                verified_announcement_at_ms,
            )
        };

        let nickname_changed = existing.as_ref().is_some_and(|p| p.nickname != eff_nick);
        let connected_changed = existing.as_ref().is_some_and(|p| !p.is_connected);
        let caps_changed = existing
            .as_ref()
            .is_some_and(|p| p.capabilities_raw != eff_caps);
        let ann_state_changed = existing
            .as_ref()
            .is_some_and(|p| p.has_verified_announcement != has_verified_announcement);
        let bridge_changed = existing
            .as_ref()
            .is_some_and(|p| p.bridge_geohash != eff_bridge);

        let prev_direct = existing.as_ref().is_some_and(|p| p.is_direct_connection);
        let prev_rssi = existing.as_ref().and_then(|p| p.rssi);

        let record = MeshPeerRecord {
            peer_id: peer_id.to_owned(),
            nickname: eff_nick,
            is_connected: true,
            is_direct_connection: prev_direct,
            noise_public_key: Some(noise_public_key.clone()),
            signing_public_key: Some(signing_public_key.clone()),
            is_verified_nickname: is_verified,
            last_seen_ms: now_ms,
            capabilities_raw: eff_caps,
            has_verified_announcement,
            verified_announcement_noise_public_key,
            bridge_geohash: eff_bridge,
            verified_announcement_at_ms: eff_ann_at,
            rssi: prev_rssi,
        };
        self.peers.insert(peer_id.to_owned(), record);

        if has_verified_announcement {
            if let Some(hist) = self.historical_peers.get(peer_id) {
                if hist.record.signing_public_key.as_deref() != Some(signing_public_key.as_slice())
                    || hist.record.noise_public_key.as_deref() != Some(noise_public_key.as_slice())
                {
                    self.historical_peers.remove(peer_id);
                }
            }
        }

        if is_new_peer && is_verified {
            self.announced_peers.insert(peer_id.to_owned());
        }

        let peer_list_changed = (is_new_peer && is_verified)
            || (was_verified != is_verified)
            || nickname_changed
            || noise_key_changed
            || signing_key_changed
            || connected_changed
            || caps_changed
            || ann_state_changed
            || bridge_changed;

        PeerUpdateResult {
            is_new_verified_peer: is_new_peer && is_verified,
            peer_list_changed,
        }
    }

    /// Atomically applies Noise-authenticated `PEER_STATE (0x21)` identity & capabilities.
    ///
    /// Preserves dynamic runtime capabilities (`GATEWAY | BRIDGE`), nickname, and bridge geohash
    /// ONLY when the existing verified announce carried the exact same Noise + Ed25519 keys.
    /// Purges any pre-existing historical entry so copied-static preannouncements can never
    /// survive Noise authentication. Returns `true` if the peer entry changed.
    pub fn apply_authenticated_peer_state(
        &mut self,
        peer_id: &str,
        authenticated_noise_public_key: Vec<u8>,
        authenticated_signing_public_key: Vec<u8>,
        authenticated_capabilities_raw: u64,
        now_ms: u64,
    ) -> bool {
        let existing = self.peers.get(peer_id).cloned();
        let announcement_matches = existing.as_ref().is_some_and(|ex| {
            ex.has_verified_announcement
                && ex.verified_announcement_noise_public_key.as_deref()
                    == Some(authenticated_noise_public_key.as_slice())
                && ex.signing_public_key.as_deref()
                    == Some(authenticated_signing_public_key.as_slice())
        });

        let effective_caps = if announcement_matches {
            let ex_caps = existing
                .as_ref()
                .and_then(|e| e.capabilities_raw)
                .unwrap_or(0);
            authenticated_capabilities_raw | (ex_caps & DYNAMIC_RUNTIME_CAPABILITY_MASK)
        } else {
            authenticated_capabilities_raw
        };

        let replacement = MeshPeerRecord {
            peer_id: peer_id.to_owned(),
            nickname: if announcement_matches {
                existing
                    .as_ref()
                    .map(|e| e.nickname.clone())
                    .unwrap_or_else(|| peer_id.to_owned())
            } else {
                peer_id.to_owned()
            },
            is_connected: true,
            is_direct_connection: existing.as_ref().is_some_and(|e| e.is_direct_connection),
            noise_public_key: Some(authenticated_noise_public_key.clone()),
            signing_public_key: Some(authenticated_signing_public_key),
            is_verified_nickname: announcement_matches
                && existing.as_ref().is_some_and(|e| e.is_verified_nickname),
            last_seen_ms: now_ms,
            capabilities_raw: Some(effective_caps),
            has_verified_announcement: announcement_matches,
            verified_announcement_noise_public_key: announcement_matches
                .then_some(authenticated_noise_public_key),
            bridge_geohash: if announcement_matches {
                existing.as_ref().and_then(|e| e.bridge_geohash.clone())
            } else {
                None
            },
            verified_announcement_at_ms: if announcement_matches {
                existing
                    .as_ref()
                    .map_or(0, |e| e.verified_announcement_at_ms)
            } else {
                0
            },
            rssi: existing.as_ref().and_then(|e| e.rssi),
        };

        let changed = existing.as_ref() != Some(&replacement);
        self.peers.insert(peer_id.to_owned(), replacement);
        self.authenticated_peers.insert(peer_id.to_owned());
        self.historical_peers.remove(peer_id);
        changed
    }

    /// Records a verified identity in the 6-hour historical peer cache for offline gossip message
    /// verification without marking the peer online.
    #[allow(clippy::too_many_arguments)]
    pub fn record_historical_peer(
        &mut self,
        peer_id: &str,
        nickname: String,
        noise_public_key: Vec<u8>,
        signing_public_key: Vec<u8>,
        announced_at_ms: u64,
        from_live_peer: bool,
        force_replace: bool,
        now_ms: u64,
        mono_now_ms: u64,
    ) -> bool {
        if peer_id == "unknown" || peer_id.is_empty() {
            return false;
        }
        let max_future = now_ms.saturating_add(ANNOUNCE_MAX_CLOCK_SKEW_MS);
        let min_past = now_ms.saturating_sub(HISTORICAL_PEER_MAX_AGE_MS);
        if announced_at_ms > max_future || announced_at_ms < min_past {
            return false;
        }

        if !force_replace {
            if let Some(active) = self.peers.get(peer_id) {
                if active
                    .noise_public_key
                    .as_deref()
                    .is_some_and(|k| k != noise_public_key.as_slice())
                {
                    return false;
                }
                if active
                    .signing_public_key
                    .as_deref()
                    .is_some_and(|k| k != signing_public_key.as_slice())
                {
                    return false;
                }
            }
        }

        // Expire any stale historical entry for this peer first.
        let existing = if let Some(entry) = self.historical_peers.get(peer_id) {
            let expired = now_ms.saturating_sub(entry.announced_at_ms) > HISTORICAL_PEER_MAX_AGE_MS
                || (!entry.from_live_peer
                    && mono_now_ms.saturating_sub(entry.recorded_at_mono_ms)
                        > UNREFERENCED_HISTORICAL_PEER_GRACE_MS);
            if expired {
                self.historical_peers.remove(peer_id);
                None
            } else {
                Some(entry.clone())
            }
        } else {
            None
        };

        if let Some(ref ex) = existing {
            if !force_replace {
                if ex
                    .record
                    .noise_public_key
                    .as_deref()
                    .is_some_and(|k| k != noise_public_key.as_slice())
                {
                    return false;
                }
                if ex
                    .record
                    .signing_public_key
                    .as_deref()
                    .is_some_and(|k| k != signing_public_key.as_slice())
                {
                    return false;
                }
                if announced_at_ms < ex.announced_at_ms {
                    if from_live_peer && !ex.from_live_peer {
                        if let Some(slot) = self.historical_peers.get_mut(peer_id) {
                            slot.from_live_peer = true;
                        }
                        self.trim_historical_peers(mono_now_ms);
                    }
                    return self.historical_peers.get(peer_id).is_some_and(|e| {
                        e.record.signing_public_key.as_deref()
                            == Some(signing_public_key.as_slice())
                    });
                }
            }
        }

        let effective_from_live = from_live_peer
            || (!force_replace && existing.as_ref().is_some_and(|e| e.from_live_peer));
        if !effective_from_live && existing.is_none() {
            let promoted_count = self
                .historical_peers
                .values()
                .filter(|e| e.from_live_peer)
                .count();
            if promoted_count >= MAX_HISTORICAL_PEERS {
                return false;
            }
        }

        let (recorded_at_mono_ms, insert_seq) = if !force_replace {
            if let Some(ref ex) = existing {
                (ex.recorded_at_mono_ms, ex.insert_seq)
            } else {
                self.historical_insert_seq = self.historical_insert_seq.saturating_add(1);
                (mono_now_ms, self.historical_insert_seq)
            }
        } else {
            self.historical_insert_seq = self.historical_insert_seq.saturating_add(1);
            (mono_now_ms, self.historical_insert_seq)
        };

        let record = MeshPeerRecord {
            peer_id: peer_id.to_owned(),
            nickname,
            is_connected: false,
            is_direct_connection: false,
            noise_public_key: Some(noise_public_key.clone()),
            signing_public_key: Some(signing_public_key.clone()),
            is_verified_nickname: true,
            last_seen_ms: announced_at_ms,
            capabilities_raw: None,
            has_verified_announcement: true,
            verified_announcement_noise_public_key: Some(noise_public_key),
            bridge_geohash: None,
            verified_announcement_at_ms: announced_at_ms,
            rssi: None,
        };
        self.historical_peers.insert(
            peer_id.to_owned(),
            HistoricalPeerEntry {
                record,
                announced_at_ms,
                from_live_peer: effective_from_live,
                recorded_at_mono_ms,
                insert_seq,
            },
        );
        self.trim_historical_peers(mono_now_ms);

        self.historical_peers.get(peer_id).is_some_and(|e| {
            e.record.signing_public_key.as_deref() == Some(signing_public_key.as_slice())
        })
    }

    /// Promotes a sync-learned historical peer entry once a verified message arrives from them.
    pub fn promote_historical_peer(&mut self, peer_id: &str, mono_now_ms: u64) {
        if let Some(entry) = self.historical_peers.get_mut(peer_id) {
            if !entry.from_live_peer {
                entry.from_live_peer = true;
                self.trim_historical_peers(mono_now_ms);
            }
        }
    }

    /// Retrieves a non-expired historical verified peer record (removing it lazily if expired).
    pub fn get_historical_peer(
        &mut self,
        peer_id: &str,
        now_ms: u64,
        mono_now_ms: u64,
    ) -> Option<MeshPeerRecord> {
        let entry = self.historical_peers.get(peer_id)?;
        let expired = now_ms.saturating_sub(entry.announced_at_ms) > HISTORICAL_PEER_MAX_AGE_MS
            || (!entry.from_live_peer
                && mono_now_ms.saturating_sub(entry.recorded_at_mono_ms)
                    > UNREFERENCED_HISTORICAL_PEER_GRACE_MS);
        if expired {
            self.historical_peers.remove(peer_id);
            return None;
        }
        Some(entry.record.clone())
    }

    fn trim_historical_peers(&mut self, mono_now_ms: u64) {
        self.historical_peers.retain(|_, entry| {
            entry.from_live_peer
                || mono_now_ms.saturating_sub(entry.recorded_at_mono_ms)
                    <= UNREFERENCED_HISTORICAL_PEER_GRACE_MS
        });

        let mut unref_count = self
            .historical_peers
            .values()
            .filter(|e| !e.from_live_peer)
            .count();
        while unref_count > MAX_UNREFERENCED_HISTORICAL_PEERS {
            let victim = self
                .historical_peers
                .iter()
                .filter(|(_, e)| !e.from_live_peer)
                .min_by_key(|(k, e)| {
                    (
                        e.recorded_at_mono_ms,
                        e.insert_seq,
                        e.announced_at_ms,
                        k.as_str(),
                    )
                })
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    self.historical_peers.remove(&k);
                    unref_count -= 1;
                }
                None => break,
            }
        }

        while self.historical_peers.len() > MAX_HISTORICAL_PEERS {
            let victim = self
                .historical_peers
                .iter()
                .filter(|(_, e)| !e.from_live_peer)
                .min_by_key(|(k, e)| {
                    (
                        e.recorded_at_mono_ms,
                        e.insert_seq,
                        e.announced_at_ms,
                        k.as_str(),
                    )
                })
                .or_else(|| {
                    self.historical_peers
                        .iter()
                        .min_by_key(|(k, e)| (e.announced_at_ms, k.as_str()))
                })
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    self.historical_peers.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Legacy unverified peer update (evicts stale duplicate-nickname peers > 10s old).
    pub fn add_or_update_legacy_peer(
        &mut self,
        peer_id: &str,
        nickname: String,
        now_ms: u64,
        mono_now_ms: u64,
    ) -> LegacyPeerUpdateResult {
        if peer_id == "unknown" || peer_id.is_empty() {
            return LegacyPeerUpdateResult {
                is_first_announce: false,
                evicted_stale_peer_ids: Vec::new(),
            };
        }
        let stale_ids: Vec<String> = self
            .peers
            .iter()
            .filter(|(id, info)| {
                info.nickname == nickname
                    && id.as_str() != peer_id
                    && !info.is_verified_nickname
                    && !info.has_verified_announcement
                    && !self.authenticated_peers.contains(id.as_str())
                    && now_ms.saturating_sub(info.last_seen_ms)
                        >= LEGACY_DUPLICATE_NICKNAME_STALE_MS
            })
            .map(|(id, _)| id.clone())
            .collect();
        for stale in &stale_ids {
            self.remove_peer(stale, now_ms, mono_now_ms);
        }

        let is_first = self.announced_peers.insert(peer_id.to_owned());
        let is_auth = self.authenticated_peers.contains(peer_id);
        if let Some(existing) = self.peers.get_mut(peer_id) {
            if !existing.is_verified_nickname && !existing.has_verified_announcement && !is_auth {
                existing.nickname = nickname;
            }
            existing.last_seen_ms = now_ms;
            existing.is_connected = true;
        } else {
            self.peers.insert(
                peer_id.to_owned(),
                MeshPeerRecord {
                    peer_id: peer_id.to_owned(),
                    nickname,
                    is_connected: true,
                    is_direct_connection: false,
                    noise_public_key: None,
                    signing_public_key: None,
                    is_verified_nickname: false,
                    last_seen_ms: now_ms,
                    capabilities_raw: None,
                    has_verified_announcement: false,
                    verified_announcement_noise_public_key: None,
                    bridge_geohash: None,
                    verified_announcement_at_ms: 0,
                    rssi: None,
                },
            );
        }
        LegacyPeerUpdateResult {
            is_first_announce: is_first,
            evicted_stale_peer_ids: stale_ids,
        }
    }

    /// Removes a peer from the active registry, demoting verified/authenticated peers into the
    /// 6-hour historical verified-peer store.
    pub fn remove_peer(
        &mut self,
        peer_id: &str,
        now_ms: u64,
        mono_now_ms: u64,
    ) -> Option<MeshPeerRecord> {
        let removed = self.peers.remove(peer_id);
        let was_auth = self.authenticated_peers.remove(peer_id);
        self.announced_peers.remove(peer_id);
        self.announced_to_peers.remove(peer_id);

        if let Some(ref info) = removed {
            if let (Some(noise), Some(signing)) = (&info.noise_public_key, &info.signing_public_key)
            {
                if info.is_verified_nickname || was_auth {
                    self.record_historical_peer(
                        peer_id,
                        info.nickname.clone(),
                        noise.clone(),
                        signing.clone(),
                        info.last_seen_ms.min(now_ms),
                        true,
                        was_auth,
                        now_ms,
                        mono_now_ms,
                    );
                }
            }
        }
        removed
    }

    /// Sweeps stale active peers (`now_ms - last_seen_ms > stale_peer_timeout_ms`) and expired
    /// historical/orphan entries. Returns the list of removed active peer IDs.
    pub fn cleanup_stale_peers(&mut self, now_ms: u64, mono_now_ms: u64) -> Vec<String> {
        // After the clock is set back, silence is measured from now, not from a time ahead of it.
        for info in self.peers.values_mut() {
            info.last_seen_ms = info.last_seen_ms.min(now_ms);
        }
        let stale: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, info)| {
                now_ms.saturating_sub(info.last_seen_ms) > self.stale_peer_timeout_ms
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &stale {
            self.remove_peer(id, now_ms, mono_now_ms);
        }
        self.historical_peers.retain(|_, entry| {
            now_ms.saturating_sub(entry.announced_at_ms) <= HISTORICAL_PEER_MAX_AGE_MS
                && (entry.from_live_peer
                    || mono_now_ms.saturating_sub(entry.recorded_at_mono_ms)
                        <= UNREFERENCED_HISTORICAL_PEER_GRACE_MS)
        });
        stale
    }

    pub fn update_last_seen(&mut self, peer_id: &str, now_ms: u64) {
        if peer_id != "unknown" {
            if let Some(info) = self.peers.get_mut(peer_id) {
                info.last_seen_ms = now_ms;
            }
        }
    }

    pub fn update_rssi(&mut self, peer_id: &str, rssi: i32) {
        if peer_id != "unknown" {
            if let Some(info) = self.peers.get_mut(peer_id) {
                info.rssi = Some(rssi);
            }
        }
    }

    pub fn has_announced_to(&self, peer_id: &str) -> bool {
        self.announced_to_peers.contains(peer_id)
    }

    pub fn mark_announced_to(&mut self, peer_id: &str) {
        self.announced_to_peers.insert(peer_id.to_owned());
    }

    pub fn get_peer(&self, peer_id: &str) -> Option<MeshPeerRecord> {
        self.peers.get(peer_id).cloned()
    }

    pub fn active_peer_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .peers
            .iter()
            .filter(|(_, info)| info.is_connected)
            .map(|(id, _)| id.clone())
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut ids, String::cmp);
        ids
    }

    fn cmp_peer_record(a: &MeshPeerRecord, b: &MeshPeerRecord) -> std::cmp::Ordering {
        a.peer_id.cmp(&b.peer_id)
    }

    pub fn all_peers(&self) -> Vec<MeshPeerRecord> {
        let mut list: Vec<MeshPeerRecord> = self.peers.values().cloned().collect();
        bitchat_wire::compact_sort_unstable_by(&mut list, Self::cmp_peer_record);
        list
    }

    pub fn verified_peers(&self) -> Vec<MeshPeerRecord> {
        let mut list: Vec<MeshPeerRecord> = self
            .peers
            .values()
            .filter(|info| info.is_verified_nickname)
            .cloned()
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut list, Self::cmp_peer_record);
        list
    }

    /// Deterministically selects the most-recently-seen connected bridge peer's advertised
    /// precision-6 rendezvous cell (tie-broken lexicographically by `peer_id`).
    pub fn advertised_bridge_geohash(&self) -> Option<String> {
        self.peers
            .values()
            .filter(|p| {
                p.is_connected
                    && p.has_verified_announcement
                    && p.capabilities_raw
                        .is_some_and(|raw| PeerCapabilities(raw).contains(PeerCapabilities::BRIDGE))
                    && p.bridge_geohash.as_deref().is_some_and(|g| !g.is_empty())
            })
            .max_by(|a, b| {
                a.last_seen_ms
                    .cmp(&b.last_seen_ms)
                    .then_with(|| b.peer_id.cmp(&a.peer_id))
            })
            .and_then(|p| p.bridge_geohash.clone())
    }

    pub fn clear(&mut self) {
        self.peers.clear();
        self.authenticated_peers.clear();
        self.historical_peers.clear();
        self.announced_peers.clear();
        self.announced_to_peers.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn announce_trust_enforces_noise_auth_ed_and_tofu_pinning() {
        let noise1 = [0x11u8; 32];
        let noise2 = [0x22u8; 32];
        let sign1 = [0x33u8; 32];
        let sign2 = [0x44u8; 32];

        // Noise key change rejected first
        assert_eq!(
            evaluate_announce_trust(true, true, Some(&noise1), &noise2, None, None, &sign1),
            AnnounceTrustDecision::RejectNoiseKeyMismatch
        );
        // Authenticated Ed25519 key mismatch overrides self-signed announce
        assert_eq!(
            evaluate_announce_trust(
                true,
                true,
                Some(&noise1),
                &noise1,
                Some(&sign1),
                Some(&sign1),
                &sign2
            ),
            AnnounceTrustDecision::RejectAuthenticatedSigningKeyMismatch
        );
        // TOFU signing key mismatch blocked
        assert_eq!(
            evaluate_announce_trust(
                true,
                true,
                Some(&noise1),
                &noise1,
                Some(&sign1),
                None,
                &sign2
            ),
            AnnounceTrustDecision::RejectSigningKeyMismatch
        );
        // Missing/invalid signature rejected
        assert_eq!(
            evaluate_announce_trust(
                false,
                true,
                Some(&noise1),
                &noise1,
                Some(&sign1),
                None,
                &sign1
            ),
            AnnounceTrustDecision::RejectMissingSignature
        );
        assert_eq!(
            evaluate_announce_trust(
                true,
                false,
                Some(&noise1),
                &noise1,
                Some(&sign1),
                None,
                &sign1
            ),
            AnnounceTrustDecision::RejectInvalidSignature
        );
        // Matching keys + valid signature verified
        assert_eq!(
            evaluate_announce_trust(
                true,
                true,
                Some(&noise1),
                &noise1,
                Some(&sign1),
                Some(&sign1),
                &sign1
            ),
            AnnounceTrustDecision::Verified
        );
    }

    #[test]
    fn registry_handles_stale_announces_0x21_supremacy_historical_orphans_and_bridge_cell() {
        let mut reg = MeshPeerRegistry::default();
        let noise = vec![0x11u8; 32];
        let sign_real = vec![0x22u8; 32];
        let sign_fake = vec![0x99u8; 32];

        // 1. Preannouncement with attacker signing key gets overwritten cleanly by Noise 0x21
        let r1 = reg.update_peer_info(
            "aaaa1111bbbb2222",
            "spoofed".into(),
            noise.clone(),
            sign_fake.clone(),
            true,
            Some(PeerCapabilities::BRIDGE.raw_value()),
            true,
            Some(noise.clone()),
            Some("9q8yyk".into()),
            10_000,
            10_000,
        );
        assert!(r1.is_new_verified_peer);
        assert_eq!(reg.advertised_bridge_geohash().as_deref(), Some("9q8yyk"));

        // Apply Noise 0x21 with real Ed25519 key -> spoofed nickname & bridge cell MUST be scrubbed!
        assert!(reg.apply_authenticated_peer_state(
            "aaaa1111bbbb2222",
            noise.clone(),
            sign_real.clone(),
            PeerCapabilities::PRIVATE_MEDIA.raw_value(),
            11_000,
        ));
        let p = reg.get_peer("aaaa1111bbbb2222").unwrap();
        assert_eq!(p.nickname, "aaaa1111bbbb2222");
        assert!(p.bridge_geohash.is_none());
        assert_eq!(p.signing_public_key.as_deref(), Some(sign_real.as_slice()));
        assert!(reg.is_peer_authenticated("aaaa1111bbbb2222"));

        // Attacker re-announcing with sign_fake is now blocked by authenticated pin!
        assert_eq!(
            reg.evaluate_announce_trust_for_peer(
                "aaaa1111bbbb2222",
                true,
                true,
                &noise,
                &sign_fake,
                12_000,
                12_000,
            ),
            AnnounceTrustDecision::RejectAuthenticatedSigningKeyMismatch
        );

        // Real peer sends verified announce at t=20_000, then out-of-order older announce at t=15_000
        reg.update_peer_info(
            "aaaa1111bbbb2222",
            "alice-new".into(),
            noise.clone(),
            sign_real.clone(),
            true,
            Some((PeerCapabilities::PRIVATE_MEDIA.union(PeerCapabilities::BRIDGE)).raw_value()),
            true,
            Some(noise.clone()),
            Some("9q8yym".into()),
            20_000,
            20_000,
        );
        reg.update_peer_info(
            "aaaa1111bbbb2222",
            "alice-old".into(),
            noise.clone(),
            sign_real.clone(),
            true,
            Some(0),
            true,
            Some(noise.clone()),
            None,
            15_000,
            21_000,
        );
        let p2 = reg.get_peer("aaaa1111bbbb2222").unwrap();
        assert_eq!(p2.nickname, "alice-new");
        assert_eq!(p2.bridge_geohash.as_deref(), Some("9q8yym"));
        assert_eq!(reg.advertised_bridge_geohash().as_deref(), Some("9q8yym"));

        // 2. Stale cleanup demotes verified live peer to historical cache
        let removed = reg.cleanup_stale_peers(250_000, 250_000);
        assert_eq!(removed, vec!["aaaa1111bbbb2222".to_owned()]);
        assert!(reg.get_peer("aaaa1111bbbb2222").is_none());
        let hist = reg
            .get_historical_peer("aaaa1111bbbb2222", 250_000, 250_000)
            .expect("demoted to historical");
        assert_eq!(
            hist.signing_public_key.as_deref(),
            Some(sign_real.as_slice())
        );

        // 3. Unreferenced historical orphan flood caps at 64 without evicting promoted live peer
        for i in 0..80u32 {
            let pid = format!("deadbeef{:08x}", i);
            let k = vec![(i & 0xFF) as u8; 32];
            assert!(reg.record_historical_peer(
                &pid,
                format!("orphan-{i}"),
                k.clone(),
                k,
                250_000,
                false,
                false,
                250_000,
                250_000 + u64::from(i),
            ));
        }
        // Promoted live peer MUST survive orphan flood!
        assert!(reg
            .get_historical_peer("aaaa1111bbbb2222", 250_100, 250_100)
            .is_some());
        // Oldest orphan (0) evicted while newest orphan (79) retained
        assert!(reg
            .get_historical_peer("deadbeef00000000", 250_100, 250_100)
            .is_none());
        assert!(reg
            .get_historical_peer("deadbeef0000004f", 250_100, 250_100)
            .is_some());

        // 4. Noise 0x21 authenticated signing key supersedes a conflicting stale TOFU key.
        let sign_spoof = vec![0xBB; 32];
        assert_eq!(
            evaluate_announce_trust(
                true,
                true,
                Some(&noise),
                &noise,
                Some(&sign_spoof),
                Some(&sign_real),
                &sign_real,
            ),
            AnnounceTrustDecision::Verified
        );
        assert_eq!(
            evaluate_announce_trust(
                true,
                true,
                Some(&noise),
                &noise,
                Some(&sign_spoof),
                None,
                &sign_real,
            ),
            AnnounceTrustDecision::RejectSigningKeyMismatch
        );
    }

    #[test]
    fn announce_response_greets_direct_peers_on_arrival_only() {
        let plan = plan_announce_response(true, true, false, false);
        assert!(plan.should_notify_peer_connected && plan.should_schedule_initial_sync);
        assert!(plan.should_send_announce_back && plan.should_schedule_afterglow);
        let plan = plan_announce_response(false, true, false, false);
        assert!(!plan.should_notify_peer_connected && !plan.should_send_announce_back);
        let plan = plan_announce_response(true, false, false, true);
        assert!(!plan.should_schedule_initial_sync && plan.should_send_announce_back);
    }

    #[test]
    fn legacy_peers_replace_stale_duplicates_and_expire() {
        let mut reg = MeshPeerRegistry::default();
        assert!(reg.is_empty());
        for id in ["", "unknown"] {
            assert!(
                !reg.add_or_update_legacy_peer(id, "x".into(), 0, 0)
                    .is_first_announce
            );
        }
        assert!(
            reg.add_or_update_legacy_peer("a", "ann".into(), 1_000, 0)
                .is_first_announce
        );
        assert!(
            !reg.add_or_update_legacy_peer("a", "ann".into(), 1_000, 0)
                .is_first_announce
        );
        let stale = 1_000 + LEGACY_DUPLICATE_NICKNAME_STALE_MS;
        let early = reg.add_or_update_legacy_peer("b", "ann".into(), stale - 1, 0);
        assert!(early.evicted_stale_peer_ids.is_empty());
        let late = reg.add_or_update_legacy_peer("c", "ann".into(), stale, 0);
        assert_eq!(late.evicted_stale_peer_ids, ["a"]);
        assert_eq!(reg.active_peer_ids(), ["b", "c"]);

        reg.update_rssi("b", -40);
        reg.mark_announced_to("b");
        assert!(reg.has_announced_to("b"));
        assert_eq!(reg.get_peer("b").unwrap().rssi, Some(-40));
        assert!(reg.verified_peers().is_empty());
        let end = stale + STALE_PEER_TIMEOUT_MS + 1;
        reg.update_last_seen("b", end);
        assert_eq!(reg.cleanup_stale_peers(end, 0), ["c"]);
        assert_eq!(reg.all_peers().len(), 1);
        reg.clear();
        assert!(reg.is_empty() && !reg.has_announced_to("b"));
    }

    #[test]
    fn historical_peers_pin_keys_and_evict_unreferenced_entries_first() {
        let mut reg = MeshPeerRegistry::default();
        let now = 1_700_000_000_000u64;
        let record = |reg: &mut MeshPeerRegistry, id: &str, sign: u8, at: u64, live, force| {
            reg.record_historical_peer(
                id,
                "n".into(),
                vec![1; 32],
                vec![sign; 32],
                at,
                live,
                force,
                now,
                0,
            )
        };
        assert!(!record(&mut reg, "unknown", 2, now, true, false));
        let too_old = now - HISTORICAL_PEER_MAX_AGE_MS - 1;
        assert!(!record(&mut reg, "p", 2, too_old, true, false));
        let future = now + ANNOUNCE_MAX_CLOCK_SKEW_MS + 1;
        assert!(!record(&mut reg, "p", 2, future, true, false));
        assert!(record(&mut reg, "p", 2, now, false, false));
        assert!(!record(&mut reg, "p", 3, now, false, false), "key pinned");
        assert!(record(&mut reg, "p", 3, now, false, true), "forced");
        // An older sighting from a live peer keeps the newer record but protects it.
        assert!(record(&mut reg, "p", 3, now - 1, true, false));

        for i in 0..=MAX_UNREFERENCED_HISTORICAL_PEERS {
            record(&mut reg, &format!("u{i}"), 2, now, false, false);
        }
        assert!(reg.get_historical_peer("u0", now, 0).is_none(), "evicted");
        assert!(reg.get_historical_peer("u1", now, 0).is_some());
        reg.promote_historical_peer("u1", 0);
        let later = UNREFERENCED_HISTORICAL_PEER_GRACE_MS + 1;
        assert!(reg.get_historical_peer("u2", now, later).is_none());
        for id in ["p", "u1"] {
            let seen = reg.get_historical_peer(id, now, later).unwrap();
            assert_eq!(seen.last_seen_ms, now);
        }
        reg.cleanup_stale_peers(now + HISTORICAL_PEER_MAX_AGE_MS + 1, later);
        assert!(reg.is_empty());
    }
}
