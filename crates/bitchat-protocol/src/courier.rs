//! Store-and-forward Courier engine, CourierDirectory selection, and Kind-1401 Bridge Drop state
//! machine matching iOS `CourierStore.swift`, `CourierDirectory.swift`, and `BridgeCourierService.swift`.

use std::collections::{HashMap, HashSet, VecDeque};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use bitchat_wire::{
    compact_sort_unstable_by, CourierEnvelope, COURIER_MAX_CIPHERTEXT_BYTES, COURIER_MAX_COPIES,
    COURIER_MAX_LIFETIME_MS, COURIER_TAG_SIZE,
};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const COURIER_MAX_ENVELOPES: usize = 40;
pub const COURIER_MAX_VERIFIED_ENVELOPES: usize = 20;
pub const COURIER_MAX_PER_FAVORITE_DEPOSITOR: usize = 5;
pub const COURIER_MAX_PER_VERIFIED_DEPOSITOR: usize = 2;
pub const COURIER_MAX_EXPIRY_SLACK_MS: u64 = 3_600_000; // 1 hour
pub const COURIER_INITIAL_COPIES: u8 = 4;
pub const COURIER_REMOTE_HANDOVER_COOLDOWN_MS: u64 = 600_000; // 10 minutes
pub const COURIER_BRIDGE_PUBLISH_COOLDOWN_MS: u64 = 1_800_000; // 30 minutes
pub const COURIER_OPENED_MESSAGE_ID_CAP: usize = 512;
pub const COURIER_MAX_HANDED_OVER_LINK_KEYS: usize = 16;
pub const COURIER_MAX_PER_MESSAGE: usize = 3;
pub const NOSTR_COURIER_FALLBACK_DELAY_MS: u64 = 60_000;

pub const BRIDGE_DROP_KIND: u32 = 1401;
pub const BRIDGE_DROP_MAX_PENDING: usize = 20;
pub const BRIDGE_DROP_MAX_PAYLOAD_BYTES: usize = 20_480; // 20 KiB
pub const BRIDGE_DROP_MAX_WATCHED_PEERS: usize = 16;
pub const BRIDGE_DROP_REFRESH_INTERVAL_MS: u64 = 1_800_000; // 30 minutes
pub const BRIDGE_DROP_ANNOUNCE_DEBOUNCE_MS: u64 = 60_000; // 60 seconds
pub const BRIDGE_DROP_EXPIRING_ID_CAP: usize = 512;
pub const BRIDGE_DROP_EXPIRING_ID_TTL_MS: u64 = 86_400_000; // 24 hours
pub const BRIDGE_DROP_MAX_REJECTED_KEYS: usize = 512;

const BRIDGE_DROP_DEDUP_DOMAIN_V2: &[u8] = b"bitchat-bridge-drop-dedup-v2";

/// Deterministic SHA-256 digest of a courier envelope's ciphertext used as a stable handle for
/// two-phase handover/spray commits.
pub fn courier_ciphertext_hash(ciphertext: &[u8]) -> [u8; 32] {
    Sha256::digest(ciphertext).into()
}

/// Computes the recipient-bound v2 Bridge Drop dedup key:
/// `"v2:" || lower_hex(SHA256("bitchat-bridge-drop-dedup-v2" || BE32(len(mid)) || mid || BE32(len(pk)) || pk))`.
pub fn bridge_drop_sender_dedup_key(message_id: &str, recipient_static_key: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(BRIDGE_DROP_DEDUP_DOMAIN_V2);
    h.update((message_id.len() as u32).to_be_bytes());
    h.update(message_id.as_bytes());
    h.update((recipient_static_key.len() as u32).to_be_bytes());
    h.update(recipient_static_key);
    let digest: [u8; 32] = h.finalize().into();
    format!("v2:{}", hex::encode(digest))
}

// ---------------------------------------------------------------------------
// Depositor Tier & Stored Envelope Model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CourierDepositorTier {
    Verified = 0,
    Favorite = 1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCourierEnvelope {
    pub envelope: CourierEnvelope,
    pub ciphertext_hash: [u8; 32],
    pub depositor_key: [u8; 32],
    pub depositor_tier: CourierDepositorTier,
    pub received_at_ms: u64,
    pub sprayed_to: Vec<[u8; 32]>,
    pub last_remote_handover_at_ms: Option<u64>,
    pub last_bridge_publish_at_ms: Option<u64>,
    pub last_direct_handover_at_ms: Option<u64>,
    pub handed_over_link_keys: Vec<[u8; 32]>,
}

impl StoredCourierEnvelope {
    fn has_progressed(&self) -> bool {
        !self.sprayed_to.is_empty() || self.last_direct_handover_at_ms.is_some()
    }

    fn is_handed_over(&self) -> bool {
        self.last_direct_handover_at_ms.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CourierDepositOutcome {
    Accepted,
    DuplicateUpdated,
    RejectedInvalid,
    RejectedExpired,
    RejectedExpiryTooFar,
    RejectedDepositorQuota,
    RejectedStoreFull,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CourierHandoverItem {
    pub ciphertext_hash: [u8; 32],
    pub envelope: CourierEnvelope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CourierSprayOffer {
    pub ciphertext_hash: [u8; 32],
    pub offered_copies: u8,
    pub envelope: CourierEnvelope,
}

/// Bounded store-and-forward courier envelope cache implementing 2-tier quotas, 5-stage priority
/// eviction, 2-phase direct/remote/bridge handovers, Binary Spray-and-Wait, and deferred-load merge.
#[derive(Debug, Clone)]
pub struct CourierStore {
    max_envelopes: usize,
    max_verified_envelopes: usize,
    max_per_favorite_depositor: usize,
    max_per_verified_depositor: usize,
    entries: Vec<StoredCourierEnvelope>,
}

impl Default for CourierStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CourierStore {
    pub fn new() -> Self {
        Self::with_limits(
            COURIER_MAX_ENVELOPES,
            COURIER_MAX_VERIFIED_ENVELOPES,
            COURIER_MAX_PER_FAVORITE_DEPOSITOR,
            COURIER_MAX_PER_VERIFIED_DEPOSITOR,
        )
    }

    pub fn with_limits(
        max_envelopes: usize,
        max_verified_envelopes: usize,
        max_per_favorite_depositor: usize,
        max_per_verified_depositor: usize,
    ) -> Self {
        Self {
            max_envelopes: max_envelopes.max(1),
            max_verified_envelopes: max_verified_envelopes.min(max_envelopes.max(1)),
            max_per_favorite_depositor: max_per_favorite_depositor.max(1),
            max_per_verified_depositor: max_per_verified_depositor.max(1),
            entries: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[StoredCourierEnvelope] {
        &self.entries
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Removes all expired envelopes (`expiry_ms <= now_ms`). Returns count removed.
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| !e.envelope.is_expired(now_ms));
        before.saturating_sub(self.entries.len())
    }

    fn per_depositor_limit(&self, tier: CourierDepositorTier) -> usize {
        match tier {
            CourierDepositorTier::Favorite => self.max_per_favorite_depositor,
            CourierDepositorTier::Verified => self.max_per_verified_depositor,
        }
    }

    fn count_by_depositor(&self, depositor_key: &[u8; 32]) -> usize {
        self.entries
            .iter()
            .filter(|e| &e.depositor_key == depositor_key)
            .count()
    }

    fn verified_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.depositor_tier == CourierDepositorTier::Verified)
            .count()
    }

    fn find_oldest_idx<F>(&self, pred: F) -> Option<usize>
    where
        F: Fn(&StoredCourierEnvelope) -> bool,
    {
        let mut best: Option<(usize, u64)> = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            if !pred(entry) {
                continue;
            }
            match best {
                None => best = Some((idx, entry.received_at_ms)),
                Some((_, best_ts)) if entry.received_at_ms < best_ts => {
                    best = Some((idx, entry.received_at_ms));
                }
                _ => {}
            }
        }
        best.map(|(idx, _)| idx)
    }

    /// 5-stage eviction priority:
    /// 1. Oldest verified & handed over
    /// 2. (Favorite incoming only) oldest any & handed over
    /// 3. Oldest verified
    /// 4. (Favorite incoming only) oldest favorite
    /// 5. Verified cannot evict favorite -> returns `false`
    fn try_evict_one_for(&mut self, incoming_tier: CourierDepositorTier) -> bool {
        if let Some(idx) = self.find_oldest_idx(|e| {
            e.depositor_tier == CourierDepositorTier::Verified && e.is_handed_over()
        }) {
            self.entries.remove(idx);
            return true;
        }
        if incoming_tier == CourierDepositorTier::Favorite {
            if let Some(idx) = self.find_oldest_idx(StoredCourierEnvelope::is_handed_over) {
                self.entries.remove(idx);
                return true;
            }
        }
        if let Some(idx) =
            self.find_oldest_idx(|e| e.depositor_tier == CourierDepositorTier::Verified)
        {
            self.entries.remove(idx);
            return true;
        }
        if incoming_tier == CourierDepositorTier::Favorite {
            if let Some(idx) = self.find_oldest_idx(|_| true) {
                self.entries.remove(idx);
                return true;
            }
        }
        false
    }

    /// Deposits a courier envelope enforcing expiry bounds, ciphertext dedup (without copy
    /// replenishment once sprayed), per-depositor quota, verified cap, and 5-stage eviction.
    pub fn deposit(
        &mut self,
        envelope: CourierEnvelope,
        depositor_key: [u8; 32],
        tier: CourierDepositorTier,
        now_ms: u64,
    ) -> CourierDepositOutcome {
        self.prune_expired(now_ms);

        if envelope.ciphertext.is_empty()
            || envelope.ciphertext.len() > COURIER_MAX_CIPHERTEXT_BYTES
        {
            return CourierDepositOutcome::RejectedInvalid;
        }
        if envelope.is_expired(now_ms) {
            return CourierDepositOutcome::RejectedExpired;
        }
        let max_expiry = now_ms
            .saturating_add(COURIER_MAX_LIFETIME_MS)
            .saturating_add(COURIER_MAX_EXPIRY_SLACK_MS);
        if envelope.expiry_ms > max_expiry {
            return CourierDepositOutcome::RejectedExpiryTooFar;
        }

        let normalized = envelope.with_copies(envelope.copies);
        let hash = courier_ciphertext_hash(&normalized.ciphertext);

        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.ciphertext_hash == hash && e.envelope.ciphertext == normalized.ciphertext)
        {
            if tier > existing.depositor_tier {
                existing.depositor_tier = tier;
            }
            if !existing.has_progressed() {
                existing.envelope.copies = existing.envelope.copies.max(normalized.copies);
            }
            return CourierDepositOutcome::DuplicateUpdated;
        }

        if self.count_by_depositor(&depositor_key) >= self.per_depositor_limit(tier) {
            return CourierDepositOutcome::RejectedDepositorQuota;
        }

        // Enforce verified tier global cap (`20`) before total cap (`40`).
        if tier == CourierDepositorTier::Verified
            && self.verified_count() >= self.max_verified_envelopes
        {
            if self.max_verified_envelopes == 0 {
                return CourierDepositOutcome::RejectedStoreFull;
            }
            // Only evict within verified tier (handed-over first, then oldest verified).
            if let Some(idx) = self
                .find_oldest_idx(|e| {
                    e.depositor_tier == CourierDepositorTier::Verified && e.is_handed_over()
                })
                .or_else(|| {
                    self.find_oldest_idx(|e| e.depositor_tier == CourierDepositorTier::Verified)
                })
            {
                self.entries.remove(idx);
            } else {
                return CourierDepositOutcome::RejectedStoreFull;
            }
        }

        if self.entries.len() >= self.max_envelopes && !self.try_evict_one_for(tier) {
            return CourierDepositOutcome::RejectedStoreFull;
        }

        self.entries.push(StoredCourierEnvelope {
            envelope: normalized,
            ciphertext_hash: hash,
            depositor_key,
            depositor_tier: tier,
            received_at_ms: now_ms,
            sprayed_to: Vec::new(),
            last_remote_handover_at_ms: None,
            last_bridge_publish_at_ms: None,
            last_direct_handover_at_ms: None,
            handed_over_link_keys: Vec::new(),
        });
        CourierDepositOutcome::Accepted
    }

    /// Phase 1 of direct BLE handover: returns envelopes matching `recipient_candidate_tags`
    /// without mutating store state. Skips prekey envelopes already handed over to
    /// `recipient_link_key`.
    pub fn plan_direct_handover(
        &mut self,
        recipient_candidate_tags: &[[u8; COURIER_TAG_SIZE]],
        recipient_link_key: Option<[u8; 32]>,
        now_ms: u64,
    ) -> Vec<CourierHandoverItem> {
        self.prune_expired(now_ms);
        let mut out = Vec::new();
        for entry in &self.entries {
            if !recipient_candidate_tags.contains(&entry.envelope.recipient_tag) {
                continue;
            }
            if entry.envelope.prekey_id.is_some() {
                if let Some(lk) = recipient_link_key {
                    if entry.handed_over_link_keys.contains(&lk) {
                        continue;
                    }
                }
            }
            out.push(CourierHandoverItem {
                ciphertext_hash: entry.ciphertext_hash,
                envelope: entry.envelope.clone(),
            });
        }
        out
    }

    /// Phase 2 of direct BLE handover: called AFTER transport send succeeds.
    /// - For v2 prekey envelopes with `retain_prekey_copy == true`: retains 1 copy (`copies = 1`),
    ///   stamps `last_direct_handover_at_ms`, and records `recipient_link_key` (up to 16).
    /// - For v1 static envelopes (or when `retain_prekey_copy == false`): removes entry.
    pub fn commit_direct_handover(
        &mut self,
        ciphertext_hash: &[u8; 32],
        recipient_link_key: Option<[u8; 32]>,
        retain_prekey_copy: bool,
        now_ms: u64,
    ) -> bool {
        let Some(pos) = self
            .entries
            .iter()
            .position(|e| &e.ciphertext_hash == ciphertext_hash)
        else {
            return false;
        };
        if self.entries[pos].envelope.prekey_id.is_some() && retain_prekey_copy {
            let entry = &mut self.entries[pos];
            entry.envelope.copies = 1;
            entry.last_direct_handover_at_ms = Some(now_ms);
            if let Some(lk) = recipient_link_key {
                if !entry.handed_over_link_keys.contains(&lk)
                    && entry.handed_over_link_keys.len() < COURIER_MAX_HANDED_OVER_LINK_KEYS
                {
                    entry.handed_over_link_keys.push(lk);
                }
            }
        } else {
            self.entries.remove(pos);
        }
        true
    }

    /// Phase 1 of speculative remote handover (non-destructive, 10m cooldown, `copies = 1`).
    pub fn plan_remote_handover(
        &mut self,
        recipient_candidate_tags: &[[u8; COURIER_TAG_SIZE]],
        now_ms: u64,
    ) -> Vec<CourierHandoverItem> {
        self.prune_expired(now_ms);
        let mut out = Vec::new();
        for entry in &self.entries {
            if !recipient_candidate_tags.contains(&entry.envelope.recipient_tag) {
                continue;
            }
            if let Some(last) = entry.last_remote_handover_at_ms {
                if now_ms.saturating_sub(last) < COURIER_REMOTE_HANDOVER_COOLDOWN_MS {
                    continue;
                }
            }
            out.push(CourierHandoverItem {
                ciphertext_hash: entry.ciphertext_hash,
                envelope: entry.envelope.with_copies(1),
            });
        }
        out
    }

    /// Phase 2 of speculative remote handover: arms the 10-minute cooldown non-destructively.
    pub fn commit_remote_handover(&mut self, ciphertext_hash: &[u8; 32], now_ms: u64) -> bool {
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| &e.ciphertext_hash == ciphertext_hash)
        else {
            return false;
        };
        entry.last_remote_handover_at_ms = Some(now_ms);
        true
    }

    /// Returns stored envelopes eligible for kind-1401 Bridge Drop publication (outside 30m cooldown).
    pub fn eligible_for_bridge_publish(&mut self, now_ms: u64) -> Vec<CourierHandoverItem> {
        self.prune_expired(now_ms);
        let mut out = Vec::new();
        for entry in &self.entries {
            if let Some(last) = entry.last_bridge_publish_at_ms {
                if now_ms.saturating_sub(last) < COURIER_BRIDGE_PUBLISH_COOLDOWN_MS {
                    continue;
                }
            }
            out.push(CourierHandoverItem {
                ciphertext_hash: entry.ciphertext_hash,
                envelope: entry.envelope.with_copies(1),
            });
        }
        out
    }

    /// Starts the 30-minute bridge-publish cooldown ONLY after a relay confirms NIP-01 `OK`.
    pub fn mark_bridge_published(&mut self, ciphertext_hash: &[u8; 32], now_ms: u64) -> bool {
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| &e.ciphertext_hash == ciphertext_hash)
        else {
            return false;
        };
        entry.last_bridge_publish_at_ms = Some(now_ms);
        true
    }

    /// Phase 1 of Binary Spray-and-Wait: computes half-copy (`copies / 2`) spray offers for `peer_key`,
    /// excluding envelopes deposited by `peer_key`, already sprayed to `peer_key`, or addressed to
    /// `peer_candidate_tags` (those use direct handover instead).
    pub fn plan_spray_copies(
        &mut self,
        peer_key: [u8; 32],
        peer_candidate_tags: &[[u8; COURIER_TAG_SIZE]],
        now_ms: u64,
    ) -> Vec<CourierSprayOffer> {
        self.prune_expired(now_ms);
        let mut out = Vec::new();
        for entry in &self.entries {
            if entry.envelope.copies <= 1 {
                continue;
            }
            if entry.depositor_key == peer_key || entry.sprayed_to.contains(&peer_key) {
                continue;
            }
            if peer_candidate_tags.contains(&entry.envelope.recipient_tag) {
                continue;
            }
            let offered = entry.envelope.copies / 2;
            if offered == 0 {
                continue;
            }
            out.push(CourierSprayOffer {
                ciphertext_hash: entry.ciphertext_hash,
                offered_copies: offered,
                envelope: entry.envelope.with_copies(offered),
            });
        }
        out
    }

    /// Phase 2 of Binary Spray-and-Wait: deducts `sent_copies` (preserving `>= 1` local copy) and
    /// records `peer_key` in `sprayed_to`.
    pub fn commit_spray_copy(
        &mut self,
        ciphertext_hash: &[u8; 32],
        peer_key: [u8; 32],
        sent_copies: u8,
    ) -> bool {
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| &e.ciphertext_hash == ciphertext_hash)
        else {
            return false;
        };
        if sent_copies == 0
            || sent_copies >= entry.envelope.copies
            || entry.sprayed_to.contains(&peer_key)
        {
            return false;
        }
        entry.envelope.copies -= sent_copies;
        entry.sprayed_to.push(peer_key);
        true
    }

    /// Deferred-load merge combining durable on-disk entries into `self` (live in-memory state):
    /// - Copy budget merge rule on `(durable_progressed, mem_progressed)`:
    ///   `(false, false) -> max`, `(true, false) -> durable`, `(false, true) -> mem`, `(true, true) -> min`.
    /// - Unions `sprayed_to` and `handed_over_link_keys` (capped at 16), upgrades `depositor_tier` to
    ///   `Favorite`, takes `max` cooldown timestamps, prunes expired, and re-enforces all 4 quotas.
    pub fn merge_durable(&mut self, durable_entries: Vec<StoredCourierEnvelope>, now_ms: u64) {
        self.prune_expired(now_ms);
        for d in durable_entries {
            if d.envelope.is_expired(now_ms)
                || d.envelope.ciphertext.is_empty()
                || d.envelope.ciphertext.len() > COURIER_MAX_CIPHERTEXT_BYTES
            {
                continue;
            }
            if let Some(m) = self.entries.iter_mut().find(|e| {
                e.ciphertext_hash == d.ciphertext_hash
                    && e.envelope.ciphertext == d.envelope.ciphertext
            }) {
                let d_prog = d.has_progressed();
                let m_prog = m.has_progressed();
                let merged_copies = match (d_prog, m_prog) {
                    (false, false) => d.envelope.copies.max(m.envelope.copies),
                    (true, false) => d.envelope.copies,
                    (false, true) => m.envelope.copies,
                    (true, true) => d.envelope.copies.min(m.envelope.copies),
                };
                m.envelope.copies = merged_copies.clamp(1, COURIER_MAX_COPIES);
                if d.depositor_tier > m.depositor_tier {
                    m.depositor_tier = d.depositor_tier;
                }
                m.received_at_ms = m.received_at_ms.min(d.received_at_ms);
                for k in d.sprayed_to {
                    if !m.sprayed_to.contains(&k) {
                        m.sprayed_to.push(k);
                    }
                }
                for lk in d.handed_over_link_keys {
                    if !m.handed_over_link_keys.contains(&lk)
                        && m.handed_over_link_keys.len() < COURIER_MAX_HANDED_OVER_LINK_KEYS
                    {
                        m.handed_over_link_keys.push(lk);
                    }
                }
                m.last_remote_handover_at_ms =
                    max_opt(m.last_remote_handover_at_ms, d.last_remote_handover_at_ms);
                m.last_bridge_publish_at_ms =
                    max_opt(m.last_bridge_publish_at_ms, d.last_bridge_publish_at_ms);
                m.last_direct_handover_at_ms =
                    max_opt(m.last_direct_handover_at_ms, d.last_direct_handover_at_ms);
            } else {
                let mut normalized = d;
                normalized.envelope.copies =
                    normalized.envelope.copies.clamp(1, COURIER_MAX_COPIES);
                normalized.ciphertext_hash =
                    courier_ciphertext_hash(&normalized.envelope.ciphertext);
                normalized
                    .handed_over_link_keys
                    .truncate(COURIER_MAX_HANDED_OVER_LINK_KEYS);
                self.entries.push(normalized);
            }
        }
        self.enforce_all_quotas();
    }

    fn enforce_all_quotas(&mut self) {
        // 1. Per-depositor caps (keep newest / non-handed-over entries per depositor).
        let mut counts: HashMap<[u8; 32], usize> = HashMap::new();
        // Sort newest-first & Favorite-first so we keep the highest-value entries within each cap.
        compact_sort_unstable_by(&mut self.entries, |a, b| {
            b.depositor_tier
                .cmp(&a.depositor_tier)
                .then_with(|| a.is_handed_over().cmp(&b.is_handed_over()))
                .then_with(|| b.received_at_ms.cmp(&a.received_at_ms))
                .then_with(|| a.ciphertext_hash.cmp(&b.ciphertext_hash))
        });
        let max_fav = self.max_per_favorite_depositor;
        let max_ver = self.max_per_verified_depositor;
        let max_ver_total = self.max_verified_envelopes;
        let max_total = self.max_envelopes;
        let mut ver_kept = 0usize;
        let mut kept = Vec::with_capacity(self.entries.len().min(max_total));
        for entry in self.entries.drain(..) {
            if kept.len() >= max_total {
                break;
            }
            if entry.depositor_tier == CourierDepositorTier::Verified && ver_kept >= max_ver_total {
                continue;
            }
            let dep_limit = match entry.depositor_tier {
                CourierDepositorTier::Favorite => max_fav,
                CourierDepositorTier::Verified => max_ver,
            };
            let c = counts.entry(entry.depositor_key).or_insert(0);
            if *c >= dep_limit {
                continue;
            }
            *c += 1;
            if entry.depositor_tier == CourierDepositorTier::Verified {
                ver_kept += 1;
            }
            kept.push(entry);
        }
        self.entries = kept;
    }
}

fn max_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

// ---------------------------------------------------------------------------
// CourierDirectory Selection Policy (matches iOS CourierDirectory.swift)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CourierPeerCandidate {
    pub peer_id: String,
    pub noise_key: Option<[u8; 32]>,
    pub is_connected: bool,
    pub is_favorite: bool,
    pub is_verified: bool,
}

/// Selects up to `limit` eligible couriers (default `COURIER_MAX_PER_MESSAGE = 3`):
/// - Must be currently connected, have a valid 32-byte `noise_key`, not equal `recipient_key`,
///   not appear in `excluded_keys`, and be either a mutual favorite or verified peer.
/// - Mutual favorites strictly precede verified non-favorites, tie-breaking deterministically by `peer_id`.
pub fn select_eligible_couriers(
    candidates: &[CourierPeerCandidate],
    recipient_key: &[u8; 32],
    excluded_keys: &[[u8; 32]],
    limit: usize,
) -> Vec<CourierPeerCandidate> {
    if limit == 0 {
        return Vec::new();
    }
    let mut eligible: Vec<CourierPeerCandidate> = candidates
        .iter()
        .filter(|c| {
            c.is_connected
                && (c.is_favorite || c.is_verified)
                && c.noise_key
                    .is_some_and(|k| &k != recipient_key && !excluded_keys.contains(&k))
        })
        .cloned()
        .collect();
    compact_sort_unstable_by(&mut eligible, |a, b| {
        b.is_favorite
            .cmp(&a.is_favorite)
            .then_with(|| a.peer_id.cmp(&b.peer_id))
    });
    eligible.truncate(limit);
    eligible
}

// ---------------------------------------------------------------------------
// ExpiringIdSet (512 cap, 24h TTL, strict `>` expiry)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiringIdSet {
    capacity: usize,
    ttl_ms: u64,
    entries: HashMap<String, u64>,
    order: VecDeque<(String, u64)>,
}

impl Default for ExpiringIdSet {
    fn default() -> Self {
        Self::new(BRIDGE_DROP_EXPIRING_ID_CAP, BRIDGE_DROP_EXPIRING_ID_TTL_MS)
    }
}

impl ExpiringIdSet {
    pub fn new(capacity: usize, ttl_ms: u64) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_ms: ttl_ms.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn prune(&mut self, now_ms: u64) {
        self.entries.retain(|_, &mut exp| exp > now_ms);
        while let Some((id, exp)) = self.order.front() {
            if *exp <= now_ms || self.entries.get(id) != Some(exp) {
                self.order.pop_front();
            } else {
                break;
            }
        }
        if self.order.len() > self.capacity.saturating_mul(2) {
            self.order
                .retain(|(id, exp)| self.entries.get(id) == Some(exp));
        }
    }

    pub fn contains(&self, id: &str, now_ms: u64) -> bool {
        self.entries.get(id).is_some_and(|&exp| exp > now_ms)
    }

    /// Inserts `id` with `expires_at = now_ms + ttl_ms`. Returns `true` if newly inserted or refreshed.
    pub fn insert(&mut self, id: String, now_ms: u64) -> bool {
        self.prune(now_ms);
        let exp = now_ms.saturating_add(self.ttl_ms);
        let existed = self.entries.insert(id.clone(), exp).is_some();
        self.order.push_back((id, exp));
        while self.entries.len() > self.capacity {
            let Some((old_id, old_exp)) = self.order.pop_front() else {
                break;
            };
            if self.entries.get(&old_id) == Some(&old_exp) {
                self.entries.remove(&old_id);
            }
        }
        if self.order.len() > self.capacity.saturating_mul(2) {
            self.order
                .retain(|(entry_id, entry_exp)| self.entries.get(entry_id) == Some(entry_exp));
        }
        !existed
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    pub fn export_entries(&self, now_ms: u64) -> Vec<(String, u64)> {
        let mut out: Vec<(String, u64)> = self
            .entries
            .iter()
            .filter(|(_, &exp)| exp > now_ms)
            .map(|(k, &v)| (k.clone(), v))
            .collect();
        compact_sort_unstable_by(&mut out, |a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        out
    }

    pub fn import_entries(&mut self, items: Vec<(String, u64)>, now_ms: u64) {
        self.prune(now_ms);
        for (id, exp) in items {
            if exp <= now_ms {
                continue;
            }
            let next_exp = self.entries.get(&id).copied().map_or(exp, |e| e.max(exp));
            self.entries.insert(id.clone(), next_exp);
            self.order.push_back((id, next_exp));
        }
        while self.entries.len() > self.capacity {
            let Some((old_id, old_exp)) = self.order.pop_front() else {
                break;
            };
            if self.entries.get(&old_id) == Some(&old_exp) {
                self.entries.remove(&old_id);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Kind-1401 Bridge Courier Drop Engine (matches iOS BridgeCourierService.swift)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBridgeDrop {
    pub dedup_key: String,
    pub message_id: String,
    pub recipient_tag_hex: String,
    pub envelope_bytes: Vec<u8>,
    pub expiry_ms: u64,
    pub queued_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeDropQueueOutcome {
    Enqueued,
    AlreadyPublished,
    AlreadyPendingOrActive,
    PreviouslyRejected,
    RejectedOversized,
    RejectedExpired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeDropInboundPreflight {
    Accepted {
        event_id: String,
        envelope: CourierEnvelope,
    },
    IgnoredWrongKind,
    IgnoredDuplicate,
    IgnoredNoMatchingTag,
    RejectedMalformed,
    RejectedOversized,
    RejectedExpired,
}

/// Sans-I/O state machine for kind-1401 Nostr Bridge Courier Drops:
/// - Pending queue (cap 20, drop-oldest) with 20 KiB payload cap
/// - Recipient-bound v2 dedup key + legacy raw `message_id` compatibility
/// - Active/held drop operation tokens so in-flight publishes cannot duplicate or race cancels
/// - Non-persisted `rejected_drop_keys` (relays rejecting an envelope stop immediate retries)
/// - Watched peer list (cap 16), 30m refresh schedule, and 60s leading+trailing announce debounce
/// - Inbound kind-1401 `#x` + Base64 + expiry preflight committing `seen_drop_event_ids` ONLY on
///   verified delivery via `mark_drop_event_consumed`
#[derive(Debug, Clone)]
pub struct BridgeCourierEngine {
    pending_drops: VecDeque<PendingBridgeDrop>,
    published_drop_keys: ExpiringIdSet,
    seen_drop_event_ids: ExpiringIdSet,
    opened_message_ids: ExpiringIdSet,
    rejected_drop_keys: HashSet<String>,
    next_op_token: u64,
    active_operations: HashMap<String, u64>,
    held_operations: HashMap<String, PendingBridgeDrop>,
    watched_peers: Vec<[u8; 32]>,
    last_refresh_ms: Option<u64>,
    announce_debounce_until_ms: Option<u64>,
    trailing_announce_pending: bool,
}

impl Default for BridgeCourierEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl BridgeCourierEngine {
    pub fn new() -> Self {
        Self {
            pending_drops: VecDeque::new(),
            published_drop_keys: ExpiringIdSet::default(),
            seen_drop_event_ids: ExpiringIdSet::default(),
            opened_message_ids: ExpiringIdSet::new(
                COURIER_OPENED_MESSAGE_ID_CAP,
                BRIDGE_DROP_EXPIRING_ID_TTL_MS,
            ),
            rejected_drop_keys: HashSet::new(),
            next_op_token: 0,
            active_operations: HashMap::new(),
            held_operations: HashMap::new(),
            watched_peers: Vec::new(),
            last_refresh_ms: None,
            announce_debounce_until_ms: None,
            trailing_announce_pending: false,
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending_drops.len()
    }

    pub fn active_operation_count(&self) -> usize {
        self.active_operations.len()
    }

    pub fn held_operation_count(&self) -> usize {
        self.held_operations.len()
    }

    pub fn watched_peers(&self) -> &[[u8; 32]] {
        &self.watched_peers
    }

    /// Updates the watched-peer list (capped at `BRIDGE_DROP_MAX_WATCHED_PEERS = 16`, deduplicated).
    pub fn set_watched_peers(&mut self, peers: Vec<[u8; 32]>) {
        let mut deduped = Vec::with_capacity(peers.len().min(BRIDGE_DROP_MAX_WATCHED_PEERS));
        for p in peers {
            if deduped.len() >= BRIDGE_DROP_MAX_WATCHED_PEERS {
                break;
            }
            if !deduped.contains(&p) {
                deduped.push(p);
            }
        }
        self.watched_peers = deduped;
    }

    pub fn should_refresh_subscriptions(&self, now_ms: u64) -> bool {
        match self.last_refresh_ms {
            None => true,
            Some(last) => now_ms.saturating_sub(last) >= BRIDGE_DROP_REFRESH_INTERVAL_MS,
        }
    }

    pub fn mark_subscriptions_refreshed(&mut self, now_ms: u64) {
        self.last_refresh_ms = Some(now_ms);
    }

    /// 60-second leading+trailing debounce for triggering bridge-drop fetches on peer announces.
    /// Returns `true` if a fetch should run immediately (leading edge); otherwise schedules a
    /// trailing fetch polled via `poll_trailing_announce(now_ms)`.
    pub fn on_peer_announce(&mut self, now_ms: u64) -> bool {
        if let Some(until) = self.announce_debounce_until_ms {
            if now_ms < until {
                self.trailing_announce_pending = true;
                return false;
            }
        }
        self.announce_debounce_until_ms =
            Some(now_ms.saturating_add(BRIDGE_DROP_ANNOUNCE_DEBOUNCE_MS));
        self.trailing_announce_pending = false;
        true
    }

    /// Returns `true` once the 60-second debounce window expires if a trailing announce arrived.
    pub fn poll_trailing_announce(&mut self, now_ms: u64) -> bool {
        if !self.trailing_announce_pending {
            return false;
        }
        if let Some(until) = self.announce_debounce_until_ms {
            if now_ms < until {
                return false;
            }
        }
        self.trailing_announce_pending = false;
        self.announce_debounce_until_ms =
            Some(now_ms.saturating_add(BRIDGE_DROP_ANNOUNCE_DEBOUNCE_MS));
        true
    }

    /// Checks whether a drop is already published under either the v2 recipient-bound key OR the
    /// legacy raw `message_id` key.
    pub fn is_drop_published(
        &self,
        message_id: &str,
        recipient_static_key: &[u8; 32],
        now_ms: u64,
    ) -> bool {
        let v2_key = bridge_drop_sender_dedup_key(message_id, recipient_static_key);
        self.published_drop_keys.contains(&v2_key, now_ms)
            || (!message_id.is_empty() && self.published_drop_keys.contains(message_id, now_ms))
    }

    /// Enqueues an outbound kind-1401 drop enforcing 20 KiB cap, expiry, published/rejected/active
    /// dedup, and 20-entry drop-oldest pending cap.
    pub fn enqueue_outbound_drop(
        &mut self,
        message_id: String,
        recipient_static_key: &[u8; 32],
        envelope: &CourierEnvelope,
        now_ms: u64,
    ) -> BridgeDropQueueOutcome {
        self.prune_expired(now_ms);
        if envelope.is_expired(now_ms) {
            return BridgeDropQueueOutcome::RejectedExpired;
        }
        let Ok(encoded) = envelope.encode() else {
            return BridgeDropQueueOutcome::RejectedOversized;
        };
        if encoded.len() > BRIDGE_DROP_MAX_PAYLOAD_BYTES {
            return BridgeDropQueueOutcome::RejectedOversized;
        }
        let dedup_key = bridge_drop_sender_dedup_key(&message_id, recipient_static_key);
        if self.published_drop_keys.contains(&dedup_key, now_ms)
            || (!message_id.is_empty() && self.published_drop_keys.contains(&message_id, now_ms))
        {
            return BridgeDropQueueOutcome::AlreadyPublished;
        }
        if self.rejected_drop_keys.contains(&dedup_key) {
            return BridgeDropQueueOutcome::PreviouslyRejected;
        }
        if self.active_operations.contains_key(&dedup_key)
            || self.held_operations.contains_key(&dedup_key)
            || self.pending_drops.iter().any(|p| p.dedup_key == dedup_key)
        {
            return BridgeDropQueueOutcome::AlreadyPendingOrActive;
        }

        while self.pending_drops.len() >= BRIDGE_DROP_MAX_PENDING {
            self.pending_drops.pop_front();
        }
        self.pending_drops.push_back(PendingBridgeDrop {
            dedup_key,
            message_id,
            recipient_tag_hex: hex::encode(envelope.recipient_tag),
            envelope_bytes: encoded,
            expiry_ms: envelope.expiry_ms,
            queued_at_ms: now_ms,
        });
        BridgeDropQueueOutcome::Enqueued
    }

    /// Claims the next pending drop for relay publication, returning `(operation_token, drop)`.
    pub fn begin_next_drop_operation(&mut self, now_ms: u64) -> Option<(u64, PendingBridgeDrop)> {
        self.prune_expired(now_ms);
        let item = self.pending_drops.pop_front()?;
        self.next_op_token = self.next_op_token.wrapping_add(1).max(1);
        let token = self.next_op_token;
        self.active_operations.insert(item.dedup_key.clone(), token);
        Some((token, item))
    }

    /// Completes an active operation:
    /// - `published == true`: records `dedup_key` in `published_drop_keys` (24h).
    /// - `rejected_by_relay == true`: records `dedup_key` in non-persisted `rejected_drop_keys`.
    /// - Otherwise (`transient_failure`): holds or drops based on `hold_for_retry`.
    pub fn finish_drop_operation(
        &mut self,
        drop: PendingBridgeDrop,
        token: u64,
        published: bool,
        rejected_by_relay: bool,
        hold_for_retry: bool,
        now_ms: u64,
    ) -> bool {
        if self.active_operations.get(&drop.dedup_key) != Some(&token) {
            return false;
        }
        self.active_operations.remove(&drop.dedup_key);
        if published {
            self.published_drop_keys.insert(drop.dedup_key, now_ms);
        } else if rejected_by_relay {
            if self.rejected_drop_keys.len() >= BRIDGE_DROP_MAX_REJECTED_KEYS {
                self.rejected_drop_keys.clear();
            }
            self.rejected_drop_keys.insert(drop.dedup_key);
        } else if hold_for_retry && drop.expiry_ms > now_ms {
            self.held_operations.insert(drop.dedup_key.clone(), drop);
        }
        true
    }

    /// Re-queues all non-expired held operations into `pending_drops` (e.g. on relay reconnect).
    pub fn release_held_operations(&mut self, now_ms: u64) -> usize {
        self.prune_expired(now_ms);
        let mut released = 0usize;
        let drained: Vec<PendingBridgeDrop> =
            self.held_operations.drain().map(|(_, v)| v).collect();
        for item in drained {
            if item.expiry_ms <= now_ms {
                continue;
            }
            while self.pending_drops.len() >= BRIDGE_DROP_MAX_PENDING {
                self.pending_drops.pop_front();
            }
            self.pending_drops.push_back(item);
            released += 1;
        }
        released
    }

    /// Preflights an inbound NIP-01 kind-1401 drop event (`#x` tag match + Base64 decode +
    /// 20 KiB cap + `CourierEnvelope::decode` + expiry + `seen_drop_event_ids` check).
    /// Does NOT commit `seen_drop_event_ids` — caller MUST call `mark_drop_event_consumed` ONLY
    /// after opening and delivering the envelope succeeds.
    pub fn preflight_inbound_drop_event(
        &mut self,
        event_id: &str,
        kind: u32,
        tags: &[Vec<String>],
        content_b64: &str,
        local_candidate_tags: &[[u8; COURIER_TAG_SIZE]],
        now_ms: u64,
    ) -> BridgeDropInboundPreflight {
        self.seen_drop_event_ids.prune(now_ms);
        if kind != BRIDGE_DROP_KIND {
            return BridgeDropInboundPreflight::IgnoredWrongKind;
        }
        if event_id.is_empty() {
            return BridgeDropInboundPreflight::RejectedMalformed;
        }
        if self.seen_drop_event_ids.contains(event_id, now_ms) {
            return BridgeDropInboundPreflight::IgnoredDuplicate;
        }
        let matching_tag = tags.iter().any(|t| {
            t.len() >= 2
                && t[0] == "x"
                && hex::decode(&t[1])
                    .ok()
                    .and_then(|b| <[u8; COURIER_TAG_SIZE]>::try_from(b).ok())
                    .is_some_and(|tag| local_candidate_tags.contains(&tag))
        });
        if !matching_tag {
            return BridgeDropInboundPreflight::IgnoredNoMatchingTag;
        }
        // Reject obviously oversized Base64 before allocating full decoded buffer.
        let max_b64 = BRIDGE_DROP_MAX_PAYLOAD_BYTES.div_ceil(3) * 4 + 4;
        if content_b64.len() > max_b64 {
            return BridgeDropInboundPreflight::RejectedOversized;
        }
        let Ok(raw) = BASE64_STANDARD.decode(content_b64.trim().as_bytes()) else {
            return BridgeDropInboundPreflight::RejectedMalformed;
        };
        if raw.len() > BRIDGE_DROP_MAX_PAYLOAD_BYTES {
            return BridgeDropInboundPreflight::RejectedOversized;
        }
        let Ok(envelope) = CourierEnvelope::decode(&raw) else {
            return BridgeDropInboundPreflight::RejectedMalformed;
        };
        if envelope.is_expired(now_ms) {
            return BridgeDropInboundPreflight::RejectedExpired;
        }
        if !local_candidate_tags.contains(&envelope.recipient_tag) {
            return BridgeDropInboundPreflight::IgnoredNoMatchingTag;
        }
        BridgeDropInboundPreflight::Accepted {
            event_id: event_id.to_owned(),
            envelope,
        }
    }

    /// Commits `event_id` as consumed ONLY after the caller successfully opened and delivered the
    /// courier envelope.
    pub fn mark_drop_event_consumed(&mut self, event_id: String, now_ms: u64) {
        self.seen_drop_event_ids.insert(event_id, now_ms);
    }

    /// Tracks opened courier `message_id`s (cap 512, 24h TTL) to suppress duplicate deliveries
    /// arriving via both BLE courier handover and kind-1401 Bridge Drop.
    pub fn record_opened_message_id(&mut self, message_id: String, now_ms: u64) -> bool {
        if self.opened_message_ids.contains(&message_id, now_ms) {
            return false;
        }
        self.opened_message_ids.insert(message_id, now_ms);
        true
    }

    pub fn prune_expired(&mut self, now_ms: u64) {
        self.pending_drops.retain(|p| p.expiry_ms > now_ms);
        self.held_operations.retain(|_, p| p.expiry_ms > now_ms);
        self.published_drop_keys.prune(now_ms);
        self.seen_drop_event_ids.prune(now_ms);
        self.opened_message_ids.prune(now_ms);
    }

    pub fn wipe(&mut self) {
        self.pending_drops.clear();
        self.published_drop_keys.clear();
        self.seen_drop_event_ids.clear();
        self.opened_message_ids.clear();
        self.rejected_drop_keys.clear();
        self.active_operations.clear();
        self.held_operations.clear();
        self.watched_peers.clear();
        self.last_refresh_ms = None;
        self.announce_debounce_until_ms = None;
        self.trailing_announce_pending = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(
        tag_byte: u8,
        ct: &[u8],
        expiry_ms: u64,
        copies: u8,
        prekey_id: Option<u32>,
    ) -> CourierEnvelope {
        CourierEnvelope::new(
            [tag_byte; COURIER_TAG_SIZE],
            expiry_ms,
            ct.to_vec(),
            copies,
            prekey_id,
        )
    }

    #[test]
    fn courier_store_quotas_five_stage_eviction_and_dedup_no_replenish() {
        let mut store = CourierStore::with_limits(4, 2, 3, 2);
        let now = 10_000u64;
        let exp = now + 60_000;
        let fav1 = [0xA1; 32];
        let fav2 = [0xA2; 32];
        let ver1 = [0xB1; 32];
        let ver2 = [0xB2; 32];

        // Expiry bounds: already expired or > 24h + 1h slack rejected.
        assert_eq!(
            store.deposit(
                env(1, b"x", now, 4, None),
                fav1,
                CourierDepositorTier::Favorite,
                now
            ),
            CourierDepositOutcome::RejectedExpired
        );
        assert_eq!(
            store.deposit(
                env(
                    1,
                    b"x",
                    now + COURIER_MAX_LIFETIME_MS + COURIER_MAX_EXPIRY_SLACK_MS + 1,
                    4,
                    None
                ),
                fav1,
                CourierDepositorTier::Favorite,
                now
            ),
            CourierDepositOutcome::RejectedExpiryTooFar
        );

        // Fill 2 verified + 2 favorite = 4 total.
        assert_eq!(
            store.deposit(
                env(1, b"v1", exp, 4, None),
                ver1,
                CourierDepositorTier::Verified,
                now
            ),
            CourierDepositOutcome::Accepted
        );
        assert_eq!(
            store.deposit(
                env(2, b"v2", exp, 4, None),
                ver1,
                CourierDepositorTier::Verified,
                now + 1
            ),
            CourierDepositOutcome::Accepted
        );
        // Verified depositor quota = 2.
        assert_eq!(
            store.deposit(
                env(3, b"v3", exp, 4, None),
                ver1,
                CourierDepositorTier::Verified,
                now + 2
            ),
            CourierDepositOutcome::RejectedDepositorQuota
        );
        assert_eq!(
            store.deposit(
                env(4, b"f1", exp, 4, None),
                fav1,
                CourierDepositorTier::Favorite,
                now + 3
            ),
            CourierDepositOutcome::Accepted
        );
        assert_eq!(
            store.deposit(
                env(5, b"f2", exp, 4, None),
                fav1,
                CourierDepositorTier::Favorite,
                now + 4
            ),
            CourierDepositOutcome::Accepted
        );

        // Dedup BEFORE spraying upgrades copies; AFTER spraying does NOT replenish!
        assert_eq!(
            store.deposit(
                env(4, b"f1", exp, 6, None),
                fav1,
                CourierDepositorTier::Favorite,
                now + 5
            ),
            CourierDepositOutcome::DuplicateUpdated
        );
        let f1_hash = courier_ciphertext_hash(b"f1");
        let peer_c = [0xCC; 32];
        let offers = store.plan_spray_copies(peer_c, &[], now + 6);
        let f1_offer = offers
            .iter()
            .find(|o| o.ciphertext_hash == f1_hash)
            .unwrap();
        assert_eq!(f1_offer.offered_copies, 3); // 6 / 2
        assert!(store.commit_spray_copy(&f1_hash, peer_c, f1_offer.offered_copies));
        // Duplicate deposit of f1 with copies=8 must NOT replenish back above 3!
        assert_eq!(
            store.deposit(
                env(4, b"f1", exp, 8, None),
                fav1,
                CourierDepositorTier::Favorite,
                now + 7
            ),
            CourierDepositOutcome::DuplicateUpdated
        );
        assert_eq!(
            store
                .entries()
                .iter()
                .find(|e| e.ciphertext_hash == f1_hash)
                .unwrap()
                .envelope
                .copies,
            3
        );

        // Favorite incoming when full evicts oldest verified (v1) -> v1 gone, f3 inserted.
        assert_eq!(
            store.deposit(
                env(6, b"f3", exp, 2, None),
                fav2,
                CourierDepositorTier::Favorite,
                now + 8
            ),
            CourierDepositOutcome::Accepted
        );
        assert!(!store
            .entries()
            .iter()
            .any(|e| e.envelope.ciphertext == b"v1"));

        // Evict last verified with another favorite, then verified incoming MUST be rejected (stage 5).
        assert_eq!(
            store.deposit(
                env(7, b"f4", exp, 2, None),
                fav2,
                CourierDepositorTier::Favorite,
                now + 9
            ),
            CourierDepositOutcome::Accepted
        );
        assert_eq!(
            store.deposit(
                env(8, b"v4", exp, 2, None),
                ver2,
                CourierDepositorTier::Verified,
                now + 10
            ),
            CourierDepositOutcome::RejectedStoreFull
        );
    }

    #[test]
    fn courier_handover_merge_directory_and_bridge_drops() {
        let mut store = CourierStore::new();
        let now = 50_000u64;
        let exp = now + 3_600_000;
        let dep = [0x11; 32];
        let link1 = [0x21; 32];
        let link2 = [0x22; 32];

        // Prekey envelope retains 1 copy on direct handover and tracks link1 so link2 still gets it.
        assert_eq!(
            store.deposit(
                env(9, b"pk-msg", exp, 4, Some(7)),
                dep,
                CourierDepositorTier::Favorite,
                now
            ),
            CourierDepositOutcome::Accepted
        );
        let plan1 = store.plan_direct_handover(&[[9; COURIER_TAG_SIZE]], Some(link1), now);
        assert_eq!(plan1.len(), 1);
        assert!(store.commit_direct_handover(
            &plan1[0].ciphertext_hash,
            Some(link1),
            true,
            now + 10
        ));
        assert_eq!(store.len(), 1);
        // Same link1 skipped, new link2 receives it!
        assert!(store
            .plan_direct_handover(&[[9; COURIER_TAG_SIZE]], Some(link1), now + 20)
            .is_empty());
        assert_eq!(
            store
                .plan_direct_handover(&[[9; COURIER_TAG_SIZE]], Some(link2), now + 20)
                .len(),
            1
        );

        // Remote handover 10m cooldown & bridge publish 30m cooldown.
        let r1 = store.plan_remote_handover(&[[9; COURIER_TAG_SIZE]], now + 30);
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].envelope.copies, 1);
        assert!(store.commit_remote_handover(&r1[0].ciphertext_hash, now + 30));
        assert!(store
            .plan_remote_handover(
                &[[9; COURIER_TAG_SIZE]],
                now + 30 + COURIER_REMOTE_HANDOVER_COOLDOWN_MS - 1
            )
            .is_empty());
        assert_eq!(
            store
                .plan_remote_handover(
                    &[[9; COURIER_TAG_SIZE]],
                    now + 30 + COURIER_REMOTE_HANDOVER_COOLDOWN_MS
                )
                .len(),
            1
        );

        let b1 = store.eligible_for_bridge_publish(now + 40);
        assert_eq!(b1.len(), 1);
        assert!(store.mark_bridge_published(&b1[0].ciphertext_hash, now + 40));
        assert!(store
            .eligible_for_bridge_publish(now + 40 + COURIER_BRIDGE_PUBLISH_COOLDOWN_MS - 1)
            .is_empty());

        // Deferred-load merge: mem progressed (copies=1), durable unprogressed (copies=4) -> keeps mem (1)!
        let mut durable_copy = store.entries()[0].clone();
        durable_copy.envelope.copies = 4;
        durable_copy.last_direct_handover_at_ms = None;
        durable_copy.sprayed_to.clear();
        durable_copy.handed_over_link_keys.clear();
        store.merge_durable(vec![durable_copy], now + 100);
        assert_eq!(store.entries()[0].envelope.copies, 1);

        // CourierDirectory: favorites strictly before verified, skips recipient & excluded.
        let rec = [0xAA; 32];
        let excl = [0xBB; 32];
        let selected = select_eligible_couriers(
            &[
                CourierPeerCandidate {
                    peer_id: "p_ver".into(),
                    noise_key: Some([1; 32]),
                    is_connected: true,
                    is_favorite: false,
                    is_verified: true,
                },
                CourierPeerCandidate {
                    peer_id: "p_fav".into(),
                    noise_key: Some([2; 32]),
                    is_connected: true,
                    is_favorite: true,
                    is_verified: false,
                },
                CourierPeerCandidate {
                    peer_id: "p_rec".into(),
                    noise_key: Some(rec),
                    is_connected: true,
                    is_favorite: true,
                    is_verified: true,
                },
                CourierPeerCandidate {
                    peer_id: "p_exc".into(),
                    noise_key: Some(excl),
                    is_connected: true,
                    is_favorite: true,
                    is_verified: true,
                },
            ],
            &rec,
            &[excl],
            COURIER_MAX_PER_MESSAGE,
        );
        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].peer_id, "p_fav");
        assert_eq!(selected[1].peer_id, "p_ver");

        // BridgeCourierEngine: outbound enqueue, active op, held retry, inbound preflight & deferred commit.
        let mut engine = BridgeCourierEngine::new();
        let test_env = env(0x5A, b"bridge-payload", exp, 1, None);
        assert_eq!(
            engine.enqueue_outbound_drop("mid-1".into(), &rec, &test_env, now),
            BridgeDropQueueOutcome::Enqueued
        );
        let (tok, drop) = engine.begin_next_drop_operation(now).unwrap();
        assert!(engine.finish_drop_operation(drop, tok, true, false, false, now + 1));
        assert!(engine.is_drop_published("mid-1", &rec, now + 2));
        assert_eq!(
            engine.enqueue_outbound_drop("mid-1".into(), &rec, &test_env, now + 2),
            BridgeDropQueueOutcome::AlreadyPublished
        );

        // Inbound preflight does NOT commit seen_drop_event_ids until mark_drop_event_consumed!
        let b64 = BASE64_STANDARD.encode(test_env.encode().unwrap());
        let tags = vec![vec!["x".to_string(), hex::encode([0x5A; COURIER_TAG_SIZE])]];
        assert!(matches!(
            engine.preflight_inbound_drop_event(
                "ev-1",
                BRIDGE_DROP_KIND,
                &tags,
                &b64,
                &[[0x5A; COURIER_TAG_SIZE]],
                now
            ),
            BridgeDropInboundPreflight::Accepted { .. }
        ));
        // Still accepted if caller failed to open and retries later!
        assert!(matches!(
            engine.preflight_inbound_drop_event(
                "ev-1",
                BRIDGE_DROP_KIND,
                &tags,
                &b64,
                &[[0x5A; COURIER_TAG_SIZE]],
                now + 5
            ),
            BridgeDropInboundPreflight::Accepted { .. }
        ));
        engine.mark_drop_event_consumed("ev-1".into(), now + 6);
        assert_eq!(
            engine.preflight_inbound_drop_event(
                "ev-1",
                BRIDGE_DROP_KIND,
                &tags,
                &b64,
                &[[0x5A; COURIER_TAG_SIZE]],
                now + 7
            ),
            BridgeDropInboundPreflight::IgnoredDuplicate
        );

        // Leading + trailing announce debounce (60s).
        assert!(engine.on_peer_announce(now));
        assert!(!engine.on_peer_announce(now + 100));
        assert!(!engine.poll_trailing_announce(now + BRIDGE_DROP_ANNOUNCE_DEBOUNCE_MS - 1));
        assert!(engine.poll_trailing_announce(now + BRIDGE_DROP_ANNOUNCE_DEBOUNCE_MS));
    }
}
