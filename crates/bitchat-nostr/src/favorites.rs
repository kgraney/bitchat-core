use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::NostrError;
use crate::friend_invite::{normalize_nostr_pubkey, FavoriteControlMessage};

/// Maximum routes retained in `NostrPeerRouteStore` (matching iOS `NostrPeerRouteStore.maxRoutes`).
pub const MAX_NOSTR_PEER_ROUTES: usize = 256;

/// Persistent relationship record between the local user and a mesh peer's 32-byte Noise static key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FavoriteRelationship {
    pub peer_noise_public_key: [u8; 32],
    /// Canonical lowercase `npub1...` if known and validated.
    pub peer_nostr_public_key: Option<String>,
    pub peer_nickname: String,
    pub is_favorite: bool,
    pub they_favorited_us: bool,
    pub favorited_at_ms: i64,
    pub last_updated_ms: i64,
}

impl FavoriteRelationship {
    pub fn is_mutual(&self) -> bool {
        self.is_favorite && self.they_favorited_us
    }

    pub fn noise_hex(&self) -> String {
        hex::encode(self.peer_noise_public_key)
    }

    pub fn short_peer_id(&self) -> String {
        hex::encode(&Sha256::digest(self.peer_noise_public_key)[..8])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FavoritePeerUpdateOutcome {
    /// True iff `they_favorited_us` transitioned (prevents duplicate UI notices on replay).
    pub state_changed: bool,
    /// Updated relationship, or `None` if the record was pruned (`!is_favorite && !they_favorited_us`).
    pub relationship: Option<FavoriteRelationship>,
}

/// Sans-I/O Favorites relationship FSM matching iOS `FavoritesPersistenceService.swift`:
/// - Enforces 32-byte Noise keys and strict `npub` validation.
/// - Prevents phantom `(is_favorite=false, they_favorited_us=false)` zombie records.
/// - Rebuilds deterministic reverse indexes (`is_mutual` > newer `last_updated_ms` > hex key).
/// - Prevents hijacking an `npub` already owned by another peer.
#[derive(Debug, Clone, Default)]
pub struct FavoritesStore {
    favorites: HashMap<[u8; 32], FavoriteRelationship>,
    noise_by_nostr_hex: HashMap<String, [u8; 32]>,
    noise_by_short_id: HashMap<String, [u8; 32]>,
}

impl FavoritesStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.favorites.len()
    }

    pub fn is_empty(&self) -> bool {
        self.favorites.is_empty()
    }

    pub fn get(&self, noise_public_key: &[u8; 32]) -> Option<FavoriteRelationship> {
        self.favorites.get(noise_public_key).cloned()
    }

    pub fn is_favorite(&self, noise_public_key: &[u8; 32]) -> bool {
        self.favorites
            .get(noise_public_key)
            .is_some_and(|r| r.is_favorite)
    }

    pub fn is_mutual(&self, noise_public_key: &[u8; 32]) -> bool {
        self.favorites
            .get(noise_public_key)
            .is_some_and(FavoriteRelationship::is_mutual)
    }

    pub fn find_by_nostr_pubkey(&self, npub_or_hex: &str) -> Option<FavoriteRelationship> {
        let (hex_key, _) = normalize_nostr_pubkey(npub_or_hex)?;
        let nk = self.noise_by_nostr_hex.get(&hex_key)?;
        self.favorites.get(nk).cloned()
    }

    pub fn find_by_short_peer_id(&self, short_peer_id: &str) -> Option<FavoriteRelationship> {
        let key = short_peer_id.trim().to_ascii_lowercase();
        let nk = self.noise_by_short_id.get(&key)?;
        self.favorites.get(nk).cloned()
    }

    pub fn all(&self) -> Vec<FavoriteRelationship> {
        let mut out: Vec<FavoriteRelationship> = self.favorites.values().cloned().collect();
        bitchat_wire::compact_sort_unstable_by(&mut out, |a, b| {
            a.peer_noise_public_key.cmp(&b.peer_noise_public_key)
        });
        out
    }

    pub fn our_favorites(&self) -> Vec<FavoriteRelationship> {
        let mut out: Vec<FavoriteRelationship> = self
            .favorites
            .values()
            .filter(|r| r.is_favorite)
            .cloned()
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut out, |a, b| {
            a.peer_noise_public_key.cmp(&b.peer_noise_public_key)
        });
        out
    }

    pub fn mutual_favorites(&self) -> Vec<FavoriteRelationship> {
        let mut out: Vec<FavoriteRelationship> = self
            .favorites
            .values()
            .filter(|r| r.is_mutual())
            .cloned()
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut out, |a, b| {
            a.peer_noise_public_key.cmp(&b.peer_noise_public_key)
        });
        out
    }

    /// Mark `noise_public_key` as favorited by us, preserving `they_favorited_us`, `favorited_at_ms`,
    /// valid existing `npub`, and valid non-placeholder nicknames.
    pub fn add_favorite(
        &mut self,
        noise_public_key: [u8; 32],
        peer_nickname: &str,
        peer_nostr_pubkey: Option<&str>,
        now_ms: i64,
    ) -> FavoriteRelationship {
        let existing = self.favorites.get(&noise_public_key).cloned();
        let resolved_npub = resolve_validated_npub(
            &self.noise_by_nostr_hex,
            noise_public_key,
            peer_nostr_pubkey,
            existing
                .as_ref()
                .and_then(|e| e.peer_nostr_public_key.as_deref()),
        );
        let resolved_nickname = resolve_nickname(
            peer_nickname,
            existing.as_ref().map(|e| e.peer_nickname.as_str()),
        );
        let rel = FavoriteRelationship {
            peer_noise_public_key: noise_public_key,
            peer_nostr_public_key: resolved_npub,
            peer_nickname: resolved_nickname,
            is_favorite: true,
            they_favorited_us: existing.as_ref().is_some_and(|e| e.they_favorited_us),
            favorited_at_ms: existing.as_ref().map_or(now_ms, |e| e.favorited_at_ms),
            last_updated_ms: now_ms,
        };
        self.favorites.insert(noise_public_key, rel.clone());
        self.rebuild_indexes();
        rel
    }

    /// Atomically establish a mutual favorite (e.g., accepting a verified `FriendInvite`).
    pub fn establish_mutual_favorite(
        &mut self,
        noise_public_key: [u8; 32],
        peer_nickname: &str,
        peer_nostr_pubkey: Option<&str>,
        now_ms: i64,
    ) -> FavoriteRelationship {
        let existing = self.favorites.get(&noise_public_key).cloned();
        let resolved_npub = resolve_validated_npub(
            &self.noise_by_nostr_hex,
            noise_public_key,
            peer_nostr_pubkey,
            existing
                .as_ref()
                .and_then(|e| e.peer_nostr_public_key.as_deref()),
        );
        let resolved_nickname = resolve_nickname(
            peer_nickname,
            existing.as_ref().map(|e| e.peer_nickname.as_str()),
        );
        let rel = FavoriteRelationship {
            peer_noise_public_key: noise_public_key,
            peer_nostr_public_key: resolved_npub,
            peer_nickname: resolved_nickname,
            is_favorite: true,
            they_favorited_us: true,
            favorited_at_ms: existing.as_ref().map_or(now_ms, |e| e.favorited_at_ms),
            last_updated_ms: now_ms,
        };
        self.favorites.insert(noise_public_key, rel.clone());
        self.rebuild_indexes();
        rel
    }

    /// Remove our favorite flag. Keeps the record if `they_favorited_us` is still true;
    /// otherwise prunes it completely. Returns the previous relationship (useful for snapshotting
    /// `peer_nostr_public_key` for `[UNFAVORITED]` delivery).
    pub fn remove_favorite(
        &mut self,
        noise_public_key: &[u8; 32],
        now_ms: i64,
    ) -> Option<FavoriteRelationship> {
        let previous = self.favorites.get(noise_public_key).cloned()?;
        if previous.they_favorited_us {
            let mut updated = previous.clone();
            updated.is_favorite = false;
            updated.last_updated_ms = now_ms;
            self.favorites.insert(*noise_public_key, updated);
        } else {
            self.favorites.remove(noise_public_key);
        }
        self.rebuild_indexes();
        Some(previous)
    }

    /// Record an inbound verified `[FAVORITED]` / `[UNFAVORITED]` state change from a peer.
    /// Prunes the record when `!is_favorite && !they_favorited_us`.
    pub fn update_peer_favorited_us(
        &mut self,
        noise_public_key: [u8; 32],
        favorited: bool,
        peer_nickname: Option<&str>,
        peer_nostr_pubkey: Option<&str>,
        now_ms: i64,
    ) -> FavoritePeerUpdateOutcome {
        let existing = self.favorites.get(&noise_public_key).cloned();
        let prev_they = existing.as_ref().is_some_and(|e| e.they_favorited_us);
        let state_changed = prev_they != favorited;

        let is_favorite = existing.as_ref().is_some_and(|e| e.is_favorite);
        if !is_favorite && !favorited {
            let removed = self.favorites.remove(&noise_public_key).is_some();
            if removed {
                self.rebuild_indexes();
            }
            return FavoritePeerUpdateOutcome {
                state_changed,
                relationship: None,
            };
        }

        let resolved_npub = resolve_validated_npub(
            &self.noise_by_nostr_hex,
            noise_public_key,
            peer_nostr_pubkey,
            existing
                .as_ref()
                .and_then(|e| e.peer_nostr_public_key.as_deref()),
        );
        let resolved_nickname = resolve_nickname(
            peer_nickname.unwrap_or(""),
            existing.as_ref().map(|e| e.peer_nickname.as_str()),
        );
        let rel = FavoriteRelationship {
            peer_noise_public_key: noise_public_key,
            peer_nostr_public_key: resolved_npub,
            peer_nickname: resolved_nickname,
            is_favorite,
            they_favorited_us: favorited,
            favorited_at_ms: existing.as_ref().map_or(now_ms, |e| e.favorited_at_ms),
            last_updated_ms: now_ms,
        };
        self.favorites.insert(noise_public_key, rel.clone());
        self.rebuild_indexes();
        FavoritePeerUpdateOutcome {
            state_changed,
            relationship: Some(rel),
        }
    }

    /// Update the stored `npub` for an existing favorite relationship without creating phantom
    /// `(false, false)` records and without stealing an `npub` owned by another peer.
    pub fn update_nostr_public_key(
        &mut self,
        noise_public_key: &[u8; 32],
        nostr_pubkey: &str,
        now_ms: i64,
    ) -> bool {
        let Some((hex_key, canonical_npub)) = normalize_nostr_pubkey(nostr_pubkey) else {
            return false;
        };
        if let Some(&owner) = self.noise_by_nostr_hex.get(&hex_key) {
            if owner != *noise_public_key {
                return false;
            }
        }
        let Some(existing) = self.favorites.get_mut(noise_public_key) else {
            return false;
        };
        if existing.peer_nostr_public_key.as_deref() == Some(canonical_npub.as_str()) {
            return true;
        }
        existing.peer_nostr_public_key = Some(canonical_npub);
        existing.last_updated_ms = now_ms;
        self.rebuild_indexes();
        true
    }

    /// Unconditionally remove a relationship (e.g., on peer block — callers must NOT send
    /// `[UNFAVORITED]` on block, and may inspect the returned record to keep blocklist Nostr metadata).
    pub fn clear_relationship(
        &mut self,
        noise_public_key: &[u8; 32],
    ) -> Option<FavoriteRelationship> {
        let removed = self.favorites.remove(noise_public_key);
        if removed.is_some() {
            self.rebuild_indexes();
        }
        removed
    }

    pub fn clear_all(&mut self) {
        self.favorites.clear();
        self.noise_by_nostr_hex.clear();
        self.noise_by_short_id.clear();
    }

    pub fn to_json(&self) -> Result<String, NostrError> {
        let mut records: Vec<FavoriteRecordDto> = self
            .favorites
            .values()
            .map(|r| FavoriteRecordDto {
                peer_noise_public_key_hex: hex::encode(r.peer_noise_public_key),
                peer_nostr_public_key: r.peer_nostr_public_key.clone(),
                peer_nickname: r.peer_nickname.clone(),
                is_favorite: r.is_favorite,
                they_favorited_us: r.they_favorited_us,
                favorited_at_ms: r.favorited_at_ms,
                last_updated_ms: r.last_updated_ms,
            })
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut records, |a, b| {
            a.peer_noise_public_key_hex
                .cmp(&b.peer_noise_public_key_hex)
        });
        serde_json::to_string(&records).map_err(|e| NostrError::InvalidJson(e.to_string()))
    }

    pub fn from_json(raw: &str) -> Result<Self, NostrError> {
        let records: Vec<FavoriteRecordDto> =
            serde_json::from_str(raw).map_err(|e| NostrError::InvalidJson(e.to_string()))?;
        let mut store = Self::new();
        for rec in records {
            let Ok(bytes) = hex::decode(rec.peer_noise_public_key_hex.trim()) else {
                continue;
            };
            let Ok(nk): Result<[u8; 32], _> = bytes.try_into() else {
                continue;
            };
            if !rec.is_favorite && !rec.they_favorited_us {
                continue;
            }
            let npub = rec
                .peer_nostr_public_key
                .as_deref()
                .and_then(normalize_nostr_pubkey)
                .map(|(_, n)| n);
            let candidate = FavoriteRelationship {
                peer_noise_public_key: nk,
                peer_nostr_public_key: npub,
                peer_nickname: resolve_nickname(&rec.peer_nickname, None),
                is_favorite: rec.is_favorite,
                they_favorited_us: rec.they_favorited_us,
                favorited_at_ms: rec.favorited_at_ms,
                last_updated_ms: rec.last_updated_ms,
            };
            match store.favorites.get(&nk) {
                Some(existing) => {
                    let merged = merge_duplicate_relationship(existing, &candidate);
                    store.favorites.insert(nk, merged);
                }
                None => {
                    store.favorites.insert(nk, candidate);
                }
            }
        }
        store.rebuild_indexes();
        Ok(store)
    }

    fn rebuild_indexes(&mut self) {
        self.noise_by_nostr_hex.clear();
        self.noise_by_short_id.clear();

        // Sort deterministically: mutual > newer last_updated_ms > lexicographic noise key.
        let mut ordered: Vec<&FavoriteRelationship> = self.favorites.values().collect();
        bitchat_wire::compact_sort_unstable_by(&mut ordered, |a, b| {
            b.is_mutual()
                .cmp(&a.is_mutual())
                .then_with(|| b.last_updated_ms.cmp(&a.last_updated_ms))
                .then_with(|| a.peer_noise_public_key.cmp(&b.peer_noise_public_key))
        });

        for rel in ordered {
            self.noise_by_short_id
                .entry(rel.short_peer_id())
                .or_insert(rel.peer_noise_public_key);
            if let Some(ref npub) = rel.peer_nostr_public_key {
                if let Some((hex_key, _)) = normalize_nostr_pubkey(npub) {
                    self.noise_by_nostr_hex
                        .entry(hex_key)
                        .or_insert(rel.peer_noise_public_key);
                }
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct FavoriteRecordDto {
    peer_noise_public_key_hex: String,
    peer_nostr_public_key: Option<String>,
    peer_nickname: String,
    is_favorite: bool,
    they_favorited_us: bool,
    favorited_at_ms: i64,
    last_updated_ms: i64,
}

fn resolve_validated_npub(
    noise_by_nostr_hex: &HashMap<String, [u8; 32]>,
    noise_public_key: [u8; 32],
    proposed: Option<&str>,
    existing: Option<&str>,
) -> Option<String> {
    if let Some(raw) = proposed {
        if let Some((hex_key, canonical_npub)) = normalize_nostr_pubkey(raw) {
            let owned_by_other = noise_by_nostr_hex
                .get(&hex_key)
                .is_some_and(|&owner| owner != noise_public_key);
            if !owned_by_other {
                return Some(canonical_npub);
            }
        }
    }
    existing
        .and_then(normalize_nostr_pubkey)
        .map(|(_, canonical)| canonical)
}

fn resolve_nickname(proposed: &str, existing: Option<&str>) -> String {
    let trimmed = proposed.trim();
    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("Unknown") {
        return trimmed.to_string();
    }
    if let Some(prev) = existing.map(str::trim).filter(|s| !s.is_empty()) {
        return prev.to_string();
    }
    if !trimmed.is_empty() {
        trimmed.to_string()
    } else {
        "Unknown".to_string()
    }
}

fn merge_duplicate_relationship(
    a: &FavoriteRelationship,
    b: &FavoriteRelationship,
) -> FavoriteRelationship {
    let (newer, older) = if b.last_updated_ms >= a.last_updated_ms {
        (b, a)
    } else {
        (a, b)
    };
    FavoriteRelationship {
        peer_noise_public_key: newer.peer_noise_public_key,
        peer_nostr_public_key: newer
            .peer_nostr_public_key
            .clone()
            .or_else(|| older.peer_nostr_public_key.clone()),
        peer_nickname: resolve_nickname(&newer.peer_nickname, Some(&older.peer_nickname)),
        is_favorite: a.is_favorite || b.is_favorite,
        they_favorited_us: a.they_favorited_us || b.they_favorited_us,
        favorited_at_ms: a.favorited_at_ms.min(b.favorited_at_ms),
        last_updated_ms: newer.last_updated_ms,
    }
}

// ---------------------------------------------------------------------------
// Anti-Hijacking Inbound Favorite Control & Unauthenticated Binding Admission
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FavoriteControlTransport {
    BleMesh {
        sender_noise_public_key: [u8; 32],
    },
    NostrAccountDm {
        authenticated_sender_pubkey_hex: String,
        resolved_noise_public_key: Option<[u8; 32]>,
    },
    NostrGeohashDm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FavoriteControlRejectReason {
    NotFavoriteControl,
    GeohashDmForbidden,
    StoresNotLoaded,
    SenderBlocked,
    SelfSender,
    NpubMismatchWithAuthenticatedSender,
    UnverifiedIdentityBinding,
    NpubOwnedByAnotherPeer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FavoriteControlAdmission {
    Admit {
        is_favorite: bool,
        noise_public_key: [u8; 32],
        /// Validated `npub1...` to persist/bind, or `None` if no new Nostr binding is authorized.
        bind_nostr_npub: Option<String>,
        /// Verified Ed25519 signing key from an extended invite bundle, if any.
        verified_signing_public_key: Option<[u8; 32]>,
        /// True iff `verified_signing_public_key` was co-signed with `ed25519=` and may be pinned.
        pin_signing_key: bool,
        /// True iff the binding was authenticated inside the peer's Noise session (BLE/Wi-Fi Aware).
        authenticated_over_noise: bool,
        /// Always `false` over Nostr (matching iOS: never leak kind-1059 DELIVERED ACK for favorite controls).
        should_send_delivered_ack: bool,
    },
    Reject {
        reason: FavoriteControlRejectReason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnauthenticatedBindingContext {
    pub stores_loaded: bool,
    pub local_noise_public_key: [u8; 32],
    pub candidate_noise_public_key: [u8; 32],
    pub candidate_signing_public_key: [u8; 32],
    pub candidate_nostr_npub: String,
    pub has_verified_ed25519_binding: bool,
    /// Noise key currently owning `candidate_nostr_npub` across Favorites + `NostrPeerRouteStore`.
    pub existing_npub_owner_noise_key: Option<[u8; 32]>,
    /// Existing stored Nostr pubkey (`npub` or 64-hex) for `candidate_noise_public_key` across
    /// Favorites + `NostrPeerRouteStore` + verified group bindings.
    pub existing_stored_nostr_pubkey_for_noise_key: Option<String>,
    /// True if `candidate_noise_public_key` is already locally known (BLE contact, favorite,
    /// identity cache, group member, or existing DM) without an existing Nostr binding.
    pub is_locally_known_contact: bool,
    /// Signing key pinned in local identity cache for `candidate_noise_public_key`, if any.
    pub pinned_signing_key: Option<[u8; 32]>,
    /// Noise-authenticated Ed25519 signing key (from `0x21` `PEER_STATE`), if any.
    pub authenticated_noise_signing_key: Option<[u8; 32]>,
}

/// Exact iOS `canBindNostrIdentityFromUnauthenticatedChannel` anti-TOFU / anti-hijacking check
/// (used for `FriendInvite` links/QR and Nostr-delivered signed `[FAVORITED]` acceptances).
pub fn can_bind_nostr_identity_from_unauthenticated_channel(
    ctx: &UnauthenticatedBindingContext,
) -> bool {
    if !ctx.stores_loaded {
        return false;
    }
    if ctx.candidate_noise_public_key == ctx.local_noise_public_key {
        return false;
    }
    let Some((candidate_hex, _)) = normalize_nostr_pubkey(&ctx.candidate_nostr_npub) else {
        return false;
    };
    if let Some(owner) = ctx.existing_npub_owner_noise_key {
        if owner != ctx.candidate_noise_public_key {
            return false;
        }
    }
    if let Some(ref existing_nostr) = ctx.existing_stored_nostr_pubkey_for_noise_key {
        let Some((existing_hex, _)) = normalize_nostr_pubkey(existing_nostr) else {
            return false;
        };
        if existing_hex != candidate_hex {
            return false;
        }
    }
    if let Some(pinned) = ctx.pinned_signing_key {
        if pinned != ctx.candidate_signing_public_key {
            return false;
        }
    }
    if let Some(auth_sk) = ctx.authenticated_noise_signing_key {
        if auth_sk != ctx.candidate_signing_public_key {
            return false;
        }
    }
    if ctx.existing_stored_nostr_pubkey_for_noise_key.is_some() {
        // Already bound to this exact same Nostr key.
        return true;
    }
    if ctx.is_locally_known_contact {
        // Critical anti-TOFU rule: a locally known BLE-only contact cannot be bound to a Nostr key
        // over an unauthenticated channel unless it carries a verified Ed25519 co-signature matching
        // its Noise-authenticated signing key.
        return ctx.has_verified_ed25519_binding
            && ctx.authenticated_noise_signing_key == Some(ctx.candidate_signing_public_key);
    }
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FavoriteControlAdmissionInput {
    pub content: String,
    pub transport: FavoriteControlTransport,
    pub local_noise_public_key: [u8; 32],
    pub is_sender_blocked: bool,
    pub stores_loaded: bool,
    /// Noise key currently owning the incoming `npub` (across Favorites + `NostrPeerRouteStore`).
    pub existing_npub_owner_noise_key: Option<[u8; 32]>,
    /// Existing stored Nostr pubkey for the target Noise key (across Favorites + `NostrPeerRouteStore` + groups).
    pub existing_stored_nostr_pubkey_for_target: Option<String>,
    /// Only needed when `NostrAccountDm` resolves an unknown Noise key from an extended invite bundle.
    pub is_locally_known_contact: bool,
    pub pinned_signing_key: Option<[u8; 32]>,
    pub authenticated_noise_signing_key: Option<[u8; 32]>,
}

/// Evaluate an inbound `[FAVORITED]` / `[UNFAVORITED]` control message against iOS/Android
/// anti-hijacking rules.
pub fn evaluate_inbound_favorite_control(
    input: &FavoriteControlAdmissionInput,
) -> FavoriteControlAdmission {
    let Some(parsed) = FavoriteControlMessage::parse(&input.content) else {
        return FavoriteControlAdmission::Reject {
            reason: FavoriteControlRejectReason::NotFavoriteControl,
        };
    };

    if input.is_sender_blocked {
        return FavoriteControlAdmission::Reject {
            reason: FavoriteControlRejectReason::SenderBlocked,
        };
    }

    match &input.transport {
        FavoriteControlTransport::NostrGeohashDm => FavoriteControlAdmission::Reject {
            reason: FavoriteControlRejectReason::GeohashDmForbidden,
        },
        FavoriteControlTransport::NostrAccountDm {
            authenticated_sender_pubkey_hex,
            resolved_noise_public_key,
        } => {
            if !input.stores_loaded {
                return FavoriteControlAdmission::Reject {
                    reason: FavoriteControlRejectReason::StoresNotLoaded,
                };
            }
            let Some((auth_hex, auth_npub)) =
                normalize_nostr_pubkey(authenticated_sender_pubkey_hex)
            else {
                return FavoriteControlAdmission::Reject {
                    reason: FavoriteControlRejectReason::NpubMismatchWithAuthenticatedSender,
                };
            };

            // If any npub token was included after `:`, it MUST normalize to the NIP-17 authenticated sender.
            if let Some(ref raw_token) = parsed.raw_npub_token {
                let Some((token_hex, _)) = normalize_nostr_pubkey(raw_token) else {
                    return FavoriteControlAdmission::Reject {
                        reason: FavoriteControlRejectReason::NpubMismatchWithAuthenticatedSender,
                    };
                };
                if token_hex != auth_hex {
                    return FavoriteControlAdmission::Reject {
                        reason: FavoriteControlRejectReason::NpubMismatchWithAuthenticatedSender,
                    };
                }
            }

            match resolved_noise_public_key {
                None => {
                    // Unknown Noise key over Nostr: ONLY admit a verified extended `[FAVORITED]`
                    // invite acceptance bound to `authenticated_sender_pubkey_hex`.
                    if !parsed.is_favorite || !parsed.has_verified_binding() {
                        return FavoriteControlAdmission::Reject {
                            reason: FavoriteControlRejectReason::UnverifiedIdentityBinding,
                        };
                    }
                    let nk = parsed.noise_public_key.unwrap();
                    let sk = parsed.signing_public_key.unwrap();
                    let bound_npub = parsed.npub.clone().unwrap();
                    let Some((bound_hex, _)) = normalize_nostr_pubkey(&bound_npub) else {
                        return FavoriteControlAdmission::Reject {
                            reason: FavoriteControlRejectReason::UnverifiedIdentityBinding,
                        };
                    };
                    if bound_hex != auth_hex {
                        return FavoriteControlAdmission::Reject {
                            reason:
                                FavoriteControlRejectReason::NpubMismatchWithAuthenticatedSender,
                        };
                    }
                    let ctx = UnauthenticatedBindingContext {
                        stores_loaded: input.stores_loaded,
                        local_noise_public_key: input.local_noise_public_key,
                        candidate_noise_public_key: nk,
                        candidate_signing_public_key: sk,
                        candidate_nostr_npub: bound_npub.clone(),
                        has_verified_ed25519_binding: parsed.has_verified_ed25519_binding(),
                        existing_npub_owner_noise_key: input.existing_npub_owner_noise_key,
                        existing_stored_nostr_pubkey_for_noise_key: input
                            .existing_stored_nostr_pubkey_for_target
                            .clone(),
                        is_locally_known_contact: input.is_locally_known_contact,
                        pinned_signing_key: input.pinned_signing_key,
                        authenticated_noise_signing_key: input.authenticated_noise_signing_key,
                    };
                    if !can_bind_nostr_identity_from_unauthenticated_channel(&ctx) {
                        return FavoriteControlAdmission::Reject {
                            reason: FavoriteControlRejectReason::UnverifiedIdentityBinding,
                        };
                    }
                    FavoriteControlAdmission::Admit {
                        is_favorite: true,
                        noise_public_key: nk,
                        bind_nostr_npub: Some(bound_npub),
                        verified_signing_public_key: Some(sk),
                        pin_signing_key: parsed.has_verified_ed25519_binding(),
                        authenticated_over_noise: false,
                        should_send_delivered_ack: false,
                    }
                }
                Some(nk) => {
                    if *nk == input.local_noise_public_key {
                        return FavoriteControlAdmission::Reject {
                            reason: FavoriteControlRejectReason::SelfSender,
                        };
                    }
                    if let Some(owner) = input.existing_npub_owner_noise_key {
                        if owner != *nk {
                            return FavoriteControlAdmission::Reject {
                                reason: FavoriteControlRejectReason::NpubOwnedByAnotherPeer,
                            };
                        }
                    }
                    // Over Nostr, NEVER overwrite an already-stored different `npub` for this Noise key.
                    // Fail closed if the stored pubkey string is present but malformed.
                    let existing_differs = input
                        .existing_stored_nostr_pubkey_for_target
                        .as_deref()
                        .is_some_and(|raw| match normalize_nostr_pubkey(raw) {
                            Some((existing_hex, _)) => existing_hex != auth_hex,
                            None => true,
                        });
                    // Nor replace a signing key we already hold for it.
                    let signing_key_ok = parsed.signing_public_key.is_some_and(|sk| {
                        input.pinned_signing_key.is_none_or(|pinned| pinned == sk)
                            && input
                                .authenticated_noise_signing_key
                                .is_none_or(|auth| auth == sk)
                    });
                    let bind_nostr_npub = if parsed.is_favorite && !existing_differs {
                        Some(auth_npub)
                    } else {
                        None
                    };
                    FavoriteControlAdmission::Admit {
                        is_favorite: parsed.is_favorite,
                        noise_public_key: *nk,
                        bind_nostr_npub,
                        verified_signing_public_key: parsed.signing_public_key.filter(|_| {
                            !existing_differs
                                && signing_key_ok
                                && parsed.has_verified_binding()
                                && parsed.noise_public_key == Some(*nk)
                        }),
                        pin_signing_key: !existing_differs
                            && signing_key_ok
                            && parsed.has_verified_ed25519_binding()
                            && parsed.noise_public_key == Some(*nk),
                        authenticated_over_noise: false,
                        should_send_delivered_ack: false,
                    }
                }
            }
        }
        FavoriteControlTransport::BleMesh {
            sender_noise_public_key,
        } => {
            if !input.stores_loaded {
                return FavoriteControlAdmission::Reject {
                    reason: FavoriteControlRejectReason::StoresNotLoaded,
                };
            }
            if *sender_noise_public_key == input.local_noise_public_key {
                return FavoriteControlAdmission::Reject {
                    reason: FavoriteControlRejectReason::SelfSender,
                };
            }
            if !parsed.is_favorite {
                // `[UNFAVORITED]` over BLE clears `they_favorited_us` and NEVER binds/mutates `npub`.
                return FavoriteControlAdmission::Admit {
                    is_favorite: false,
                    noise_public_key: *sender_noise_public_key,
                    bind_nostr_npub: None,
                    verified_signing_public_key: None,
                    pin_signing_key: false,
                    authenticated_over_noise: true,
                    should_send_delivered_ack: true,
                };
            }
            // Over BLE, bare `[FAVORITED]:<npub>` MUST NOT bind `npub` (prevents mesh npub hijacking).
            // Only bind when an extended Schnorr proof binds this exact `sender_noise_public_key`
            // and the `npub` is not already owned by a different Noise key.
            let verified_matches_sender = parsed.has_verified_binding()
                && parsed.noise_public_key == Some(*sender_noise_public_key);
            let owned_by_other = input
                .existing_npub_owner_noise_key
                .is_some_and(|owner| owner != *sender_noise_public_key);
            let signing_key_ok = parsed.signing_public_key.is_some_and(|sk| {
                input.pinned_signing_key.is_none_or(|pinned| pinned == sk)
                    && input
                        .authenticated_noise_signing_key
                        .is_none_or(|auth| auth == sk)
            });

            let bind_nostr_npub = if verified_matches_sender && !owned_by_other && signing_key_ok {
                parsed.npub.clone()
            } else {
                None
            };
            FavoriteControlAdmission::Admit {
                is_favorite: true,
                noise_public_key: *sender_noise_public_key,
                bind_nostr_npub,
                verified_signing_public_key: if verified_matches_sender
                    && !owned_by_other
                    && signing_key_ok
                {
                    parsed.signing_public_key
                } else {
                    None
                },
                pin_signing_key: verified_matches_sender
                    && !owned_by_other
                    && signing_key_ok
                    && parsed.has_verified_ed25519_binding(),
                authenticated_over_noise: true,
                should_send_delivered_ack: true,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// NoisePayloadType::NostrRouteExchange (0x22) Inbound Admission
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NostrRouteExchangeAdmission {
    Admit {
        nostr_pubkey_hex: String,
        nostr_npub: String,
        signing_public_key: [u8; 32],
        pin_signing_key: bool,
        is_route_refresh: bool,
    },
    Reject,
}

/// Validate a UTF-8 `NoisePayloadType::NostrRouteExchange (0x22)` payload received over an
/// authenticated Noise session.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_nostr_route_exchange_inbound(
    payload_utf8: &str,
    sender_noise_public_key: &[u8; 32],
    local_noise_public_key: &[u8; 32],
    allow_nostr_route_exchange: bool,
    has_local_consent: bool,
    is_sender_or_nostr_blocked: bool,
    existing_npub_owner_noise_key: Option<[u8; 32]>,
) -> NostrRouteExchangeAdmission {
    if !allow_nostr_route_exchange
        || !has_local_consent
        || is_sender_or_nostr_blocked
        || sender_noise_public_key == local_noise_public_key
    {
        return NostrRouteExchangeAdmission::Reject;
    }
    let Some(parsed) = FavoriteControlMessage::parse(payload_utf8) else {
        return NostrRouteExchangeAdmission::Reject;
    };
    if !parsed.is_favorite
        || !parsed.has_verified_binding()
        || parsed.noise_public_key != Some(*sender_noise_public_key)
    {
        return NostrRouteExchangeAdmission::Reject;
    }
    let Some(npub) = parsed.npub.clone() else {
        return NostrRouteExchangeAdmission::Reject;
    };
    let Some((nostr_pubkey_hex, nostr_npub)) = normalize_nostr_pubkey(&npub) else {
        return NostrRouteExchangeAdmission::Reject;
    };
    if let Some(owner) = existing_npub_owner_noise_key {
        if owner != *sender_noise_public_key {
            return NostrRouteExchangeAdmission::Reject;
        }
    }
    NostrRouteExchangeAdmission::Admit {
        nostr_pubkey_hex,
        nostr_npub,
        signing_public_key: parsed.signing_public_key.unwrap(),
        pin_signing_key: parsed.has_verified_ed25519_binding(),
        is_route_refresh: parsed.is_route_refresh,
    }
}

// ---------------------------------------------------------------------------
// NostrPeerRouteStore (Verified Noise <-> Nostr Route Mapping, Cap 256)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NostrPeerRoute {
    pub peer_noise_public_key: [u8; 32],
    pub nostr_pubkey_hex: String,
    pub peer_nickname: String,
    pub updated_at_ms: i64,
}

impl NostrPeerRoute {
    pub fn short_peer_id(&self) -> String {
        hex::encode(&Sha256::digest(self.peer_noise_public_key)[..8])
    }
}

/// Bounded verified Noise-key <-> Nostr-pubkey store matching iOS `NostrPeerRouteStore.swift`:
/// - Cap: `MAX_NOSTR_PEER_ROUTES` (256).
/// - Never hijacks a `nostr_pubkey_hex` owned by another `peer_noise_public_key`.
/// - Only `authenticated_over_noise == true` may replace an existing peer's Nostr pubkey
///   or LRU-evict the oldest route when at capacity.
#[derive(Debug, Clone)]
pub struct NostrPeerRouteStore {
    max_routes: usize,
    routes: HashMap<[u8; 32], NostrPeerRoute>,
    noise_by_nostr_hex: HashMap<String, [u8; 32]>,
    noise_by_short_id: HashMap<String, [u8; 32]>,
}

impl Default for NostrPeerRouteStore {
    fn default() -> Self {
        Self::new(MAX_NOSTR_PEER_ROUTES)
    }
}

impl NostrPeerRouteStore {
    pub fn new(max_routes: usize) -> Self {
        Self {
            max_routes: max_routes.max(1),
            routes: HashMap::new(),
            noise_by_nostr_hex: HashMap::new(),
            noise_by_short_id: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    pub fn upsert(
        &mut self,
        peer_noise_public_key: [u8; 32],
        nostr_pubkey_or_npub: &str,
        peer_nickname: &str,
        now_ms: i64,
        authenticated_over_noise: bool,
    ) -> bool {
        let Some((hex_key, _)) = normalize_nostr_pubkey(nostr_pubkey_or_npub) else {
            return false;
        };
        if let Some(&owner) = self.noise_by_nostr_hex.get(&hex_key) {
            if owner != peer_noise_public_key {
                return false;
            }
        }
        if let Some(existing) = self.routes.get(&peer_noise_public_key) {
            if existing.nostr_pubkey_hex != hex_key && !authenticated_over_noise {
                return false;
            }
            let resolved_nick = resolve_nickname(peer_nickname, Some(&existing.peer_nickname));
            if existing.nostr_pubkey_hex == hex_key && existing.peer_nickname == resolved_nick {
                return true;
            }
            let updated = NostrPeerRoute {
                peer_noise_public_key,
                nostr_pubkey_hex: hex_key,
                peer_nickname: resolved_nick,
                updated_at_ms: now_ms,
            };
            self.routes.insert(peer_noise_public_key, updated);
            self.rebuild_indexes();
            return true;
        }

        if self.routes.len() >= self.max_routes {
            if !authenticated_over_noise {
                return false;
            }
            // Evict oldest route by (updated_at_ms, peer_noise_public_key).
            if let Some(victim) = self
                .routes
                .values()
                .min_by_key(|r| (r.updated_at_ms, r.peer_noise_public_key))
                .map(|r| r.peer_noise_public_key)
            {
                self.routes.remove(&victim);
            }
        }

        let route = NostrPeerRoute {
            peer_noise_public_key,
            nostr_pubkey_hex: hex_key,
            peer_nickname: resolve_nickname(peer_nickname, None),
            updated_at_ms: now_ms,
        };
        self.routes.insert(peer_noise_public_key, route);
        self.rebuild_indexes();
        true
    }

    pub fn route_for_noise_key(&self, noise_public_key: &[u8; 32]) -> Option<NostrPeerRoute> {
        self.routes.get(noise_public_key).cloned()
    }

    pub fn route_for_nostr_pubkey(&self, npub_or_hex: &str) -> Option<NostrPeerRoute> {
        let (hex_key, _) = normalize_nostr_pubkey(npub_or_hex)?;
        let nk = self.noise_by_nostr_hex.get(&hex_key)?;
        self.routes.get(nk).cloned()
    }

    pub fn route_for_short_peer_id(&self, short_peer_id: &str) -> Option<NostrPeerRoute> {
        let key = short_peer_id.trim().to_ascii_lowercase();
        let nk = self.noise_by_short_id.get(&key)?;
        self.routes.get(nk).cloned()
    }

    pub fn remove(&mut self, noise_public_key: &[u8; 32]) -> Option<NostrPeerRoute> {
        let removed = self.routes.remove(noise_public_key);
        if removed.is_some() {
            self.rebuild_indexes();
        }
        removed
    }

    pub fn clear(&mut self) {
        self.routes.clear();
        self.noise_by_nostr_hex.clear();
        self.noise_by_short_id.clear();
    }

    pub fn all(&self) -> Vec<NostrPeerRoute> {
        let mut out: Vec<NostrPeerRoute> = self.routes.values().cloned().collect();
        bitchat_wire::compact_sort_unstable_by(&mut out, |a, b| {
            a.peer_noise_public_key.cmp(&b.peer_noise_public_key)
        });
        out
    }

    pub fn to_json(&self) -> Result<String, NostrError> {
        let mut records: Vec<NostrPeerRouteDto> = self
            .routes
            .values()
            .map(|r| NostrPeerRouteDto {
                peer_noise_public_key_hex: hex::encode(r.peer_noise_public_key),
                nostr_pubkey_hex: r.nostr_pubkey_hex.clone(),
                peer_nickname: r.peer_nickname.clone(),
                updated_at_ms: r.updated_at_ms,
            })
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut records, |a, b| {
            a.peer_noise_public_key_hex
                .cmp(&b.peer_noise_public_key_hex)
        });
        serde_json::to_string(&records).map_err(|e| NostrError::InvalidJson(e.to_string()))
    }

    pub fn from_json(raw: &str, max_routes: usize) -> Result<Self, NostrError> {
        let records: Vec<NostrPeerRouteDto> =
            serde_json::from_str(raw).map_err(|e| NostrError::InvalidJson(e.to_string()))?;
        let mut store = Self::new(max_routes);
        let mut parsed: Vec<NostrPeerRoute> = Vec::new();
        for rec in records {
            let Ok(bytes) = hex::decode(rec.peer_noise_public_key_hex.trim()) else {
                continue;
            };
            let Ok(nk): Result<[u8; 32], _> = bytes.try_into() else {
                continue;
            };
            let Some((hex_key, _)) = normalize_nostr_pubkey(&rec.nostr_pubkey_hex) else {
                continue;
            };
            parsed.push(NostrPeerRoute {
                peer_noise_public_key: nk,
                nostr_pubkey_hex: hex_key,
                peer_nickname: resolve_nickname(&rec.peer_nickname, None),
                updated_at_ms: rec.updated_at_ms,
            });
        }
        // Keep newest first up to max_routes, preserving uniqueness on both keys.
        bitchat_wire::compact_sort_unstable_by(&mut parsed, |a, b| {
            b.updated_at_ms
                .cmp(&a.updated_at_ms)
                .then_with(|| a.peer_noise_public_key.cmp(&b.peer_noise_public_key))
        });
        for route in parsed {
            if store.routes.len() >= store.max_routes {
                break;
            }
            if store.routes.contains_key(&route.peer_noise_public_key)
                || store
                    .noise_by_nostr_hex
                    .contains_key(&route.nostr_pubkey_hex)
            {
                continue;
            }
            store.routes.insert(route.peer_noise_public_key, route);
            store.rebuild_indexes();
        }
        Ok(store)
    }

    fn rebuild_indexes(&mut self) {
        self.noise_by_nostr_hex.clear();
        self.noise_by_short_id.clear();
        let mut ordered: Vec<&NostrPeerRoute> = self.routes.values().collect();
        bitchat_wire::compact_sort_unstable_by(&mut ordered, |a, b| {
            b.updated_at_ms
                .cmp(&a.updated_at_ms)
                .then_with(|| a.peer_noise_public_key.cmp(&b.peer_noise_public_key))
        });
        for route in ordered {
            self.noise_by_nostr_hex
                .entry(route.nostr_pubkey_hex.clone())
                .or_insert(route.peer_noise_public_key);
            self.noise_by_short_id
                .entry(route.short_peer_id())
                .or_insert(route.peer_noise_public_key);
        }
    }
}

#[derive(Serialize, Deserialize)]
struct NostrPeerRouteDto {
    peer_noise_public_key_hex: String,
    nostr_pubkey_hex: String,
    peer_nickname: String,
    updated_at_ms: i64,
}

// ---------------------------------------------------------------------------
// Offline FavoriteNotificationQueue (Coalescing + Sender-Identity Guard)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingFavoriteNotification {
    pub peer_id: String,
    pub is_favorite: bool,
    pub cached_nostr_npub: Option<String>,
    pub sender_nostr_pubkey_hex: Option<String>,
    pub custom_favorite_payload: Option<String>,
}

/// In-memory coalescing queue for deferred `[FAVORITED]` / `[UNFAVORITED]` notifications,
/// matching iOS `FavoriteNotificationQueue.swift`:
/// - Coalesces rapid toggles across full-key and 16-hex short peer ID aliases.
/// - Preserves `cached_nostr_npub` across `fav -> unfav` transitions.
/// - Binds entries to `sender_nostr_pubkey_hex` and drops stale entries if local identity rotates.
#[derive(Debug, Clone, Default)]
pub struct FavoriteNotificationQueue {
    pending: HashMap<String, PendingFavoriteNotification>,
}

impl FavoriteNotificationQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn enqueue(
        &mut self,
        peer_id: &str,
        is_favorite: bool,
        cached_nostr_npub: Option<&str>,
        sender_nostr_pubkey_hex: Option<&str>,
        custom_favorite_payload: Option<&str>,
    ) {
        let canonical_peer = peer_id.trim().to_ascii_lowercase();
        if canonical_peer.is_empty() {
            return;
        }
        let existing = self.remove_matching_aliases(&canonical_peer);
        let norm_sender = sender_nostr_pubkey_hex
            .and_then(normalize_nostr_pubkey)
            .map(|(h, _)| h);
        let same_sender = existing
            .as_ref()
            .is_some_and(|e| e.sender_nostr_pubkey_hex == norm_sender);
        let norm_npub = cached_nostr_npub
            .and_then(normalize_nostr_pubkey)
            .map(|(_, n)| n)
            .or_else(|| {
                if same_sender {
                    existing.as_ref().and_then(|e| e.cached_nostr_npub.clone())
                } else {
                    None
                }
            });
        let resolved_payload = if is_favorite {
            custom_favorite_payload.map(str::to_string).or_else(|| {
                if same_sender {
                    existing
                        .as_ref()
                        .and_then(|e| e.custom_favorite_payload.clone())
                } else {
                    None
                }
            })
        } else {
            None
        };

        self.pending.insert(
            canonical_peer.clone(),
            PendingFavoriteNotification {
                peer_id: canonical_peer,
                is_favorite,
                cached_nostr_npub: norm_npub,
                sender_nostr_pubkey_hex: norm_sender,
                custom_favorite_payload: resolved_payload,
            },
        );
    }

    /// Non-destructive alias-aware lookup matching `peer_id` or its canonical 16-hex short peer ID.
    pub fn peek_for_peer(&self, peer_id: &str) -> Option<PendingFavoriteNotification> {
        let canonical = peer_id.trim().to_ascii_lowercase();
        let target_short = short_hex_alias(&canonical);
        self.pending
            .iter()
            .find(|(k, _)| {
                k.as_str() == canonical
                    || target_short
                        .as_deref()
                        .is_some_and(|s| short_hex_alias(k).as_deref() == Some(s))
            })
            .map(|(_, v)| v.clone())
    }

    /// Drops any queued entry bound to a different sender pubkey than `current_sender_pubkey_hex`,
    /// leaving unbound entries (`None`) and matching entries intact. Returns the number removed.
    pub fn prune_mismatched_sender(&mut self, current_sender_pubkey_hex: &str) -> usize {
        let Some((current_hex, _)) = normalize_nostr_pubkey(current_sender_pubkey_hex) else {
            return 0;
        };
        let before = self.pending.len();
        self.pending.retain(|_, entry| {
            entry
                .sender_nostr_pubkey_hex
                .as_deref()
                .is_none_or(|expected| expected == current_hex)
        });
        before - self.pending.len()
    }

    /// Take and remove any pending notification matching `peer_id` (or its 16-hex short alias).
    /// - If the entry is bound to a specific sender and `current_sender_pubkey_hex` is `None`,
    ///   keeps the entry queued and returns `None` (wait until local identity is ready).
    /// - If `current_sender_pubkey_hex` is `Some` and differs from the bound sender, drops it.
    pub fn take_ready_for_peer(
        &mut self,
        peer_id: &str,
        current_sender_pubkey_hex: Option<&str>,
    ) -> Option<PendingFavoriteNotification> {
        let canonical = peer_id.trim().to_ascii_lowercase();
        let peeked = self.peek_for_peer(&canonical)?;
        if peeked.sender_nostr_pubkey_hex.is_some() && current_sender_pubkey_hex.is_none() {
            return None;
        }
        let entry = self.remove_matching_aliases(&canonical)?;
        if sender_identity_matches(&entry, current_sender_pubkey_hex) {
            Some(entry)
        } else {
            None
        }
    }

    /// Drain all pending notifications ready for `current_sender_pubkey_hex`.
    /// Entries bound to a sender stay queued when `current_sender_pubkey_hex` is `None`;
    /// entries bound to a different sender are dropped.
    pub fn take_all_ready(
        &mut self,
        current_sender_pubkey_hex: Option<&str>,
    ) -> Vec<PendingFavoriteNotification> {
        let all = std::mem::take(&mut self.pending);
        let mut ready = Vec::new();
        for (k, entry) in all {
            if entry.sender_nostr_pubkey_hex.is_some() && current_sender_pubkey_hex.is_none() {
                self.pending.insert(k, entry);
            } else if sender_identity_matches(&entry, current_sender_pubkey_hex) {
                ready.push(entry);
            }
        }
        bitchat_wire::compact_sort_unstable_by(&mut ready, |a, b| a.peer_id.cmp(&b.peer_id));
        ready
    }

    /// Cancel any pending notifications for `peer_id` or its 16-hex short alias (e.g., on block).
    pub fn cancel(&mut self, peer_id: &str) -> bool {
        let canonical = peer_id.trim().to_ascii_lowercase();
        self.remove_matching_aliases(&canonical).is_some()
    }

    pub fn clear(&mut self) {
        self.pending.clear();
    }

    pub fn peek_all(&self) -> Vec<PendingFavoriteNotification> {
        let mut out: Vec<PendingFavoriteNotification> = self.pending.values().cloned().collect();
        bitchat_wire::compact_sort_unstable_by(&mut out, |a, b| a.peer_id.cmp(&b.peer_id));
        out
    }

    fn remove_matching_aliases(
        &mut self,
        canonical_peer: &str,
    ) -> Option<PendingFavoriteNotification> {
        let target_short = short_hex_alias(canonical_peer);
        let mut matching_keys: Vec<String> = self
            .pending
            .keys()
            .filter(|k| {
                k.as_str() == canonical_peer
                    || target_short
                        .as_deref()
                        .is_some_and(|s| short_hex_alias(k).as_deref() == Some(s))
            })
            .cloned()
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut matching_keys, String::cmp);
        let mut last = None;
        for key in matching_keys {
            if let Some(entry) = self.pending.remove(&key) {
                last = Some(entry);
            }
        }
        last
    }
}

fn short_hex_alias(peer_id: &str) -> Option<String> {
    let clean = peer_id.trim().to_ascii_lowercase();
    if let Some(fp) = clean.strip_prefix("contact_") {
        if fp.len() == 64 && fp.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(fp[..16].to_string());
        }
        return None;
    }
    let bare = clean.strip_prefix("noise:").unwrap_or(&clean);
    if bare.len() == 16 && bare.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(bare.to_string());
    }
    if bare.len() == 64 && bare.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(bare).ok()?;
        return Some(hex::encode(&Sha256::digest(&bytes)[..8]));
    }
    None
}

fn sender_identity_matches(
    entry: &PendingFavoriteNotification,
    current_sender_pubkey_hex: Option<&str>,
) -> bool {
    let Some(expected) = entry.sender_nostr_pubkey_hex.as_deref() else {
        return true;
    };
    let Some(current_raw) = current_sender_pubkey_hex else {
        return false;
    };
    match normalize_nostr_pubkey(current_raw) {
        Some((current_hex, _)) => current_hex == expected,
        None => false,
    }
}
