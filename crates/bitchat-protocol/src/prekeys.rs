//! One-Time Prekey lifecycle stores (`LocalPrekeyStore`, `PrekeyBundleStore`, and
//! `PendingPrekeyBundleQueue`) matching iOS `LocalPrekeyStore.swift`, `PrekeyBundleStore.swift`,
//! and `PrekeyBundleManager.swift`.

use std::collections::{HashMap, HashSet, VecDeque};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use bitchat_wire::{compact_sort_unstable_by, PrekeyBundle, PrekeyEntry, PREKEY_MAX_COUNT};
use serde_json::{Map, Value};
use zeroize::Zeroize;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const PREKEY_BATCH_SIZE: usize = PREKEY_MAX_COUNT; // 8
pub const PREKEY_REPLENISH_THRESHOLD: usize = 3;
pub const PREKEY_CONSUMED_GRACE_MS: u64 = 48 * 60 * 60 * 1_000; // 48 hours
pub const PREKEY_UNCONSUMED_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1_000; // 30 days
pub const PREKEY_MAX_FUTURE_SKEW_MS: u64 = 300_000; // 5 minutes
pub const PREKEY_RESET_FLOOR_OFFSET_MS: u64 = 299_000; // 5 minutes - 1 second
pub const PREKEY_SNAPSHOT_MAX_BYTES: usize = 65_536; // 64 KiB
pub const PREKEY_SNAPSHOT_MAX_RECORDS: usize = 256;
pub const PREKEY_BUNDLE_MAX_PEERS: usize = 200;
pub const PREKEY_STORE_BUNDLE_MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1_000; // 7 days
pub const PREKEY_PENDING_QUEUE_CAP: usize = 64;
pub const PREKEY_REBROADCAST_INTERVAL_MS: u64 = 3_600_000; // 1 hour

/// Computes elapsed time since `recorded_ms` hardening against backward wall-clock jumps:
/// if `recorded_ms` is more than `max_future_skew_ms` (5 minutes) ahead of `now_ms`, returns
/// `u64::MAX` so consumed or stale keys cannot stay pinned indefinitely after a clock rollback.
pub const fn prekey_clock_skew_safe_elapsed_ms(
    now_ms: u64,
    recorded_ms: u64,
    max_future_skew_ms: u64,
) -> u64 {
    if recorded_ms > now_ms {
        if recorded_ms - now_ms > max_future_skew_ms {
            u64::MAX
        } else {
            0
        }
    } else {
        now_ms - recorded_ms
    }
}

/// Strictly monotonic `generated_at` bump (`max(now_ms, previous + 1)`).
pub const fn prekey_next_generated_at(previous_ms: u64, now_ms: u64) -> u64 {
    let min_next = previous_ms.saturating_add(1);
    if now_ms > min_next {
        now_ms
    } else {
        min_next
    }
}

/// Whether our own prekey bundle is due for periodic gossip rebroadcast (1 hour).
pub const fn prekey_should_rebroadcast(last_broadcast_ms: Option<u64>, now_ms: u64) -> bool {
    match last_broadcast_ms {
        None => true,
        Some(last) => now_ms.saturating_sub(last) >= PREKEY_REBROADCAST_INTERVAL_MS,
    }
}

// ---------------------------------------------------------------------------
// LocalPrekeyStore (Owner's Own One-Time X25519 Prekeys)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub struct LocalPrekeyRecord {
    pub id: u32,
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub created_at_ms: u64,
    pub consumed_at_ms: Option<u64>,
}

impl std::fmt::Debug for LocalPrekeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalPrekeyRecord")
            .field("id", &self.id)
            .field("created_at_ms", &self.created_at_ms)
            .field("consumed_at_ms", &self.consumed_at_ms)
            .finish_non_exhaustive()
    }
}

impl Drop for LocalPrekeyRecord {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

impl LocalPrekeyRecord {
    pub fn is_expired(&self, now_ms: u64) -> bool {
        if let Some(consumed_at) = self.consumed_at_ms {
            prekey_clock_skew_safe_elapsed_ms(now_ms, consumed_at, PREKEY_MAX_FUTURE_SKEW_MS)
                >= PREKEY_CONSUMED_GRACE_MS
        } else {
            prekey_clock_skew_safe_elapsed_ms(now_ms, self.created_at_ms, PREKEY_MAX_FUTURE_SKEW_MS)
                >= PREKEY_UNCONSUMED_RETENTION_MS
        }
    }
}

/// Milliseconds from the Unix epoch to Swift's reference date, 2001-01-01T00:00:00Z.
const APPLE_REFERENCE_DATE_MS: f64 = 978_307_200_000.0;

fn ms_to_apple_reference_secs(unix_ms: u64) -> f64 {
    (unix_ms as f64 - APPLE_REFERENCE_DATE_MS) / 1_000.0
}

pub(crate) fn apple_reference_secs_to_ms(secs: f64) -> Option<u64> {
    let ms = (secs * 1_000.0 + APPLE_REFERENCE_DATE_MS).round();
    // Every whole number up to 2^53 is exact in an `f64`.
    (0.0..=9_007_199_254_740_992.0)
        .contains(&ms)
        .then_some(ms as u64)
}

/// Manages this device's own Curve25519 one-time prekeys with monotonic `generated_at`,
/// idempotent 48h consumed grace retention, 30d unconsumed retention, clock-skew-hardened expiry,
/// replenishment (<= 3 -> 8), reset floor clamping, and validated JSON snapshot export/import.
pub struct LocalPrekeyStore {
    next_id: u32,
    generated_at_ms: u64,
    records: Vec<LocalPrekeyRecord>,
}

impl Default for LocalPrekeyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LocalPrekeyStore {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl LocalPrekeyStore {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            generated_at_ms: 0,
            records: Vec::new(),
        }
    }

    pub fn next_id(&self) -> u32 {
        self.next_id
    }

    pub fn generated_at_ms(&self) -> u64 {
        self.generated_at_ms
    }

    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    pub fn unconsumed_count(&self) -> usize {
        self.records
            .iter()
            .filter(|r| r.consumed_at_ms.is_none())
            .count()
    }

    /// Returns up to `PREKEY_BATCH_SIZE (8)` unconsumed prekeys sorted by `id` ascending,
    /// ready to be signed into a `PrekeyBundle`.
    pub fn current_bundle_prekeys(&self) -> Vec<PrekeyEntry> {
        let mut entries: Vec<PrekeyEntry> = self
            .records
            .iter()
            .filter(|r| r.consumed_at_ms.is_none())
            .map(|r| PrekeyEntry {
                id: r.id,
                public_key: r.public_key,
            })
            .collect();
        compact_sort_unstable_by(&mut entries, |a, b| a.id.cmp(&b.id));
        entries.truncate(PREKEY_BATCH_SIZE);
        entries
    }

    /// Looks up the private key for `id` if present and not expired at `now_ms`.
    pub fn private_key_for(&self, id: u32, now_ms: u64) -> Option<[u8; 32]> {
        self.records
            .iter()
            .find(|r| r.id == id && !r.is_expired(now_ms))
            .map(|r| r.private_key)
    }

    /// Marks `id` consumed once (idempotent: never resets the 48h grace window) and advances
    /// `generated_at_ms` strictly monotonically when transitioning from unconsumed -> consumed.
    pub fn mark_consumed(&mut self, id: u32, now_ms: u64) -> bool {
        let Some(rec) = self.records.iter_mut().find(|r| r.id == id) else {
            return false;
        };
        if rec.consumed_at_ms.is_some() {
            return false;
        }
        rec.consumed_at_ms = Some(now_ms);
        self.generated_at_ms = prekey_next_generated_at(self.generated_at_ms, now_ms);
        self.enforce_record_cap();
        true
    }

    /// Ensures `self.records.len() <= PREKEY_SNAPSHOT_MAX_RECORDS` (256) by evicting the oldest
    /// consumed records first (zeroizing removed keys) so exported snapshots always round-trip.
    fn enforce_record_cap(&mut self) {
        while self.records.len() > PREKEY_SNAPSHOT_MAX_RECORDS {
            let victim_idx = self
                .records
                .iter()
                .enumerate()
                .filter(|(_, r)| r.consumed_at_ms.is_some())
                .min_by_key(|(_, r)| (r.consumed_at_ms.unwrap_or(u64::MAX), r.created_at_ms, r.id))
                .or_else(|| {
                    self.records
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, r)| (r.created_at_ms, r.id))
                })
                .map(|(i, _)| i);
            let Some(idx) = victim_idx else {
                break;
            };
            let mut removed = self.records.remove(idx);
            removed.private_key.zeroize();
        }
    }

    /// Removes expired consumed (>= 48h) and unconsumed (>= 30d) prekeys, zeroizing removed keys.
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let before = self.records.len();
        self.records.retain(|r| !r.is_expired(now_ms));
        before.saturating_sub(self.records.len())
    }

    /// Replenishes unconsumed prekeys up to `PREKEY_BATCH_SIZE (8)` whenever unconsumed count
    /// drops to `<= PREKEY_REPLENISH_THRESHOLD (3)`, advancing `generated_at_ms` monotonically.
    /// Returns `true` if any new prekeys were generated.
    pub fn replenish_if_needed<F>(&mut self, now_ms: u64, mut generate_keypair: F) -> bool
    where
        F: FnMut() -> Option<([u8; 32], [u8; 32])>,
    {
        self.prune_expired(now_ms);
        let unconsumed = self.unconsumed_count();
        if unconsumed > PREKEY_REPLENISH_THRESHOLD {
            return false;
        }
        let needed = PREKEY_BATCH_SIZE.saturating_sub(unconsumed);
        let mut added = false;
        for _ in 0..needed {
            let Some((priv_key, pub_key)) = generate_keypair() else {
                break;
            };
            let id = self.allocate_next_id();
            self.records.push(LocalPrekeyRecord {
                id,
                private_key: priv_key,
                public_key: pub_key,
                created_at_ms: now_ms,
                consumed_at_ms: None,
            });
            added = true;
        }
        if added {
            self.generated_at_ms = prekey_next_generated_at(self.generated_at_ms, now_ms);
        }
        self.enforce_record_cap();
        added
    }

    /// Clears all prekeys and regenerates a fresh batch of `PREKEY_BATCH_SIZE (8)`, clamping any
    /// caller-supplied `min_generated_at` floor to `now_ms + 299_000` (5m - 1s) so future-skewed
    /// peer bundles can never poison our bundle timestamp past the 5m skew acceptance window.
    pub fn reset_and_regenerate<F>(
        &mut self,
        min_generated_at: Option<u64>,
        now_ms: u64,
        mut generate_keypair: F,
    ) -> bool
    where
        F: FnMut() -> Option<([u8; 32], [u8; 32])>,
    {
        for rec in &mut self.records {
            rec.private_key.zeroize();
        }
        self.records.clear();

        let max_allowed_floor = now_ms.saturating_add(PREKEY_RESET_FLOOR_OFFSET_MS);
        let clamped_min = min_generated_at.unwrap_or(0).min(max_allowed_floor);
        let target_base = clamped_min.max(self.generated_at_ms);
        self.generated_at_ms =
            prekey_next_generated_at(target_base, now_ms).min(max_allowed_floor.max(now_ms));

        let mut added = false;
        for _ in 0..PREKEY_BATCH_SIZE {
            let Some((priv_key, pub_key)) = generate_keypair() else {
                break;
            };
            let id = self.allocate_next_id();
            self.records.push(LocalPrekeyRecord {
                id,
                private_key: priv_key,
                public_key: pub_key,
                created_at_ms: now_ms,
                consumed_at_ms: None,
            });
            added = true;
        }
        added
    }

    fn allocate_next_id(&mut self) -> u32 {
        let mut candidate = self.next_id.max(1);
        while self.records.iter().any(|r| r.id == candidate) {
            candidate = candidate.wrapping_add(1).max(1);
        }
        self.next_id = candidate.wrapping_add(1).max(1);
        candidate
    }

    /// Exports a JSON snapshot in the iOS `prekeysV1` schema, so identity backups and linked
    /// devices can carry it across platforms: `{ nextID, generatedAt, records: [...] }` with record
    /// dates in seconds since 2001-01-01 (Swift's default `Date` encoding).
    pub fn export_snapshot_json(&self) -> Result<Vec<u8>, &'static str> {
        if self.records.len() > PREKEY_SNAPSHOT_MAX_RECORDS {
            return Err("record count exceeds 256 cap");
        }
        let mut records_arr = Vec::with_capacity(self.records.len());
        for rec in &self.records {
            let mut obj = Map::new();
            obj.insert("id".to_string(), Value::from(rec.id));
            obj.insert(
                "privateKey".to_string(),
                Value::String(BASE64_STANDARD.encode(rec.private_key)),
            );
            obj.insert(
                "publicKey".to_string(),
                Value::String(BASE64_STANDARD.encode(rec.public_key)),
            );
            obj.insert(
                "createdAt".to_string(),
                Value::from(ms_to_apple_reference_secs(rec.created_at_ms)),
            );
            if let Some(c) = rec.consumed_at_ms {
                obj.insert(
                    "consumedAt".to_string(),
                    Value::from(ms_to_apple_reference_secs(c)),
                );
            }
            records_arr.push(Value::Object(obj));
        }
        let mut root = Map::new();
        root.insert("nextID".to_string(), Value::from(self.next_id));
        root.insert("generatedAt".to_string(), Value::from(self.generated_at_ms));
        root.insert("records".to_string(), Value::Array(records_arr));
        let bytes = serde_json::to_vec(&Value::Object(root)).map_err(|_| "encode failed")?;
        if bytes.len() > PREKEY_SNAPSHOT_MAX_BYTES {
            return Err("snapshot exceeds 64 KiB cap");
        }
        Ok(bytes)
    }

    /// Imports a validated JSON snapshot, in the iOS schema of [`Self::export_snapshot_json`] or
    /// this crate's earlier one (`nextId`, dates in Unix milliseconds), enforcing `<= 64 KiB`, `<= 256` records, unique IDs,
    /// caller-verified X25519 key derivation (`derive_and_validate_pk`), and
    /// `next_id = max(decoded.next_id, max_id + 1)`.
    pub fn import_snapshot_json<F>(
        json_bytes: &[u8],
        mut derive_and_validate_pk: F,
    ) -> Result<Self, &'static str>
    where
        F: FnMut(&[u8; 32]) -> Option<[u8; 32]>,
    {
        if json_bytes.len() > PREKEY_SNAPSHOT_MAX_BYTES {
            return Err("snapshot exceeds 64 KiB cap");
        }
        let val: Value = serde_json::from_slice(json_bytes).map_err(|_| "invalid json")?;
        let obj = val.as_object().ok_or("root must be object")?;
        let ios_schema = obj.contains_key("nextID");
        let parse_date = |v: &Value| {
            if ios_schema {
                v.as_f64().and_then(apple_reference_secs_to_ms)
            } else {
                v.as_u64()
            }
        };
        let decoded_next_id = obj
            .get(if ios_schema { "nextID" } else { "nextId" })
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(1);
        let generated_at_ms = obj.get("generatedAt").and_then(Value::as_u64).unwrap_or(0);
        let records_arr = obj
            .get("records")
            .and_then(Value::as_array)
            .ok_or("missing records array")?;
        if records_arr.len() > PREKEY_SNAPSHOT_MAX_RECORDS {
            return Err("record count exceeds 256 cap");
        }
        let mut seen_ids = HashSet::with_capacity(records_arr.len());
        let mut records = Vec::with_capacity(records_arr.len());
        let mut max_id = 0u32;
        for item in records_arr {
            let rec_obj = item.as_object().ok_or("record must be object")?;
            let id = rec_obj
                .get("id")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or("invalid record id")?;
            if !seen_ids.insert(id) {
                return Err("duplicate prekey id");
            }
            let priv_b64 = rec_obj
                .get("privateKey")
                .and_then(Value::as_str)
                .ok_or("missing privateKey")?;
            let priv_raw = BASE64_STANDARD
                .decode(priv_b64)
                .map_err(|_| "invalid privateKey base64")?;
            let priv_key: [u8; 32] = priv_raw.try_into().map_err(|_| "invalid privateKey len")?;
            let derived_pub = derive_and_validate_pk(&priv_key).ok_or("invalid x25519 key")?;
            if let Some(pub_b64) = rec_obj.get("publicKey").and_then(Value::as_str) {
                let pub_raw = BASE64_STANDARD
                    .decode(pub_b64)
                    .map_err(|_| "invalid publicKey base64")?;
                let pub_arr: [u8; 32] = pub_raw.try_into().map_err(|_| "invalid publicKey len")?;
                if pub_arr != derived_pub {
                    return Err("publicKey does not match privateKey");
                }
            }
            let created_at_ms = match rec_obj.get("createdAt") {
                None | Some(Value::Null) => 0,
                Some(v) => parse_date(v).ok_or("invalid createdAt")?,
            };
            let consumed_at_ms = match rec_obj.get("consumedAt") {
                None | Some(Value::Null) => None,
                Some(v) => Some(parse_date(v).ok_or("invalid consumedAt")?),
            };
            max_id = max_id.max(id);
            records.push(LocalPrekeyRecord {
                id,
                private_key: priv_key,
                public_key: derived_pub,
                created_at_ms,
                consumed_at_ms,
            });
        }
        let next_id = decoded_next_id.max(max_id.saturating_add(1)).max(1);
        Ok(Self {
            next_id,
            generated_at_ms,
            records,
        })
    }

    pub fn wipe(&mut self) {
        for rec in &mut self.records {
            rec.private_key.zeroize();
        }
        self.records.clear();
        self.next_id = 1;
        self.generated_at_ms = 0;
    }
}

// ---------------------------------------------------------------------------
// PrekeyBundleStore (Remote Peers' Authenticated Bundles & Assignment State)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPeerPrekeyBundle {
    pub noise_static_key: [u8; 32],
    pub signing_public_key: [u8; 32],
    pub bundle: PrekeyBundle,
    pub updated_at_ms: u64,
    pub used_ids: Vec<u32>,
    pub assignments: HashMap<String, u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrekeyBundleStoreOutcome {
    Stored,
    IgnoredStale,
    RejectedInvalid,
    RejectedFutureSkew,
    RejectedExpired,
}

/// Bounded (200-peer LRU) cache of remote peers' Ed25519-authenticated one-time prekey bundles
/// with unchanged `(id, pubkey)` consumption carryover, Noise `0x21` key-pin invalidation,
/// idempotent lowest-unused-ID assignment, and fail-closed deferred-load merge.
#[derive(Debug, Clone)]
pub struct PrekeyBundleStore {
    max_peers: usize,
    bundles: HashMap<[u8; 32], StoredPeerPrekeyBundle>,
}

impl Default for PrekeyBundleStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PrekeyBundleStore {
    pub fn new() -> Self {
        Self::with_max_peers(PREKEY_BUNDLE_MAX_PEERS)
    }

    pub fn with_max_peers(max_peers: usize) -> Self {
        Self {
            max_peers: max_peers.max(1),
            bundles: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.bundles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bundles.is_empty()
    }

    pub fn get(&self, noise_static_key: &[u8; 32]) -> Option<&StoredPeerPrekeyBundle> {
        self.bundles.get(noise_static_key)
    }

    pub fn clear(&mut self) {
        self.bundles.clear();
    }

    /// Stores an already-signature-verified `PrekeyBundle` bound to `signing_public_key`.
    pub fn store_verified_bundle(
        &mut self,
        bundle: PrekeyBundle,
        signing_public_key: [u8; 32],
        now_ms: u64,
    ) -> PrekeyBundleStoreOutcome {
        if bundle.validate().is_err() || signing_public_key == [0u8; 32] {
            return PrekeyBundleStoreOutcome::RejectedInvalid;
        }
        if bundle.generated_at > now_ms.saturating_add(PREKEY_MAX_FUTURE_SKEW_MS) {
            return PrekeyBundleStoreOutcome::RejectedFutureSkew;
        }
        if now_ms.saturating_sub(bundle.generated_at) > PREKEY_STORE_BUNDLE_MAX_AGE_MS {
            return PrekeyBundleStoreOutcome::RejectedExpired;
        }
        let owner = bundle.noise_static_public_key;

        let (carried_used, carried_assignments) = if let Some(existing) = self.bundles.get(&owner) {
            if existing.signing_public_key == signing_public_key {
                if bundle.generated_at <= existing.bundle.generated_at {
                    return PrekeyBundleStoreOutcome::IgnoredStale;
                }
                // Carry over consumption/assignments ONLY for prekeys whose `(id, public_key)`
                // are identical in the new bundle.
                let mut surviving_ids = HashSet::new();
                for np in &bundle.prekeys {
                    if existing
                        .bundle
                        .prekeys
                        .iter()
                        .any(|op| op.id == np.id && op.public_key == np.public_key)
                    {
                        surviving_ids.insert(np.id);
                    }
                }
                let used: Vec<u32> = existing
                    .used_ids
                    .iter()
                    .copied()
                    .filter(|id| surviving_ids.contains(id))
                    .collect();
                let mut assigns = HashMap::new();
                for (mid, &pid) in &existing.assignments {
                    if surviving_ids.contains(&pid) {
                        assigns.insert(mid.clone(), pid);
                    }
                }
                (used, assigns)
            } else {
                // Signing key rotated (authenticated by Noise 0x21): clear old consumption state.
                (Vec::new(), HashMap::new())
            }
        } else {
            (Vec::new(), HashMap::new())
        };

        self.bundles.insert(
            owner,
            StoredPeerPrekeyBundle {
                noise_static_key: owner,
                signing_public_key,
                bundle,
                updated_at_ms: now_ms,
                used_ids: carried_used,
                assignments: carried_assignments,
            },
        );
        self.evict_lru_if_needed();
        PrekeyBundleStoreOutcome::Stored
    }

    /// Noise `0x21` key-pin guard: removes any cached bundle for `noise_static_key` whose stored
    /// `signing_public_key` does NOT match the newly authenticated key.
    pub fn invalidate_unless_signed_by(
        &mut self,
        noise_static_key: &[u8; 32],
        authenticated_signing_key: &[u8; 32],
    ) -> bool {
        if let Some(existing) = self.bundles.get(noise_static_key) {
            if &existing.signing_public_key != authenticated_signing_key {
                self.bundles.remove(noise_static_key);
                return true;
            }
        }
        false
    }

    /// Assigns a one-time prekey for `(message_id, recipient_noise_key)`:
    /// - Returns `None` if no fresh bundle exists or all prekeys are exhausted.
    /// - Idempotent: if `message_id` was already assigned an ID still present in the bundle,
    ///   returns that same `PrekeyEntry`.
    /// - Otherwise selects the **lowest unused `id`**, records it in `used_ids` & `assignments`,
    ///   updates LRU `updated_at_ms`, and returns it.
    pub fn assign_prekey(
        &mut self,
        message_id: &str,
        recipient_noise_key: &[u8; 32],
        now_ms: u64,
    ) -> Option<PrekeyEntry> {
        if message_id.is_empty() {
            return None;
        }
        let entry = self.bundles.get_mut(recipient_noise_key)?;
        if now_ms.saturating_sub(entry.bundle.generated_at) > PREKEY_STORE_BUNDLE_MAX_AGE_MS {
            self.bundles.remove(recipient_noise_key);
            return None;
        }
        if let Some(&existing_id) = entry.assignments.get(message_id) {
            if let Some(&pk) = entry.bundle.prekeys.iter().find(|p| p.id == existing_id) {
                entry.updated_at_ms = now_ms;
                return Some(pk);
            }
        }
        let mut best: Option<PrekeyEntry> = None;
        for &pk in &entry.bundle.prekeys {
            if entry.used_ids.contains(&pk.id) {
                continue;
            }
            if best.is_none_or(|b| pk.id < b.id) {
                best = Some(pk);
            }
        }
        let chosen = best?;
        entry.used_ids.push(chosen.id);
        entry.assignments.insert(message_id.to_owned(), chosen.id);
        entry.updated_at_ms = now_ms;
        Some(chosen)
    }

    /// Removes all expired remote bundles (`age > 7d`).
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let before = self.bundles.len();
        self.bundles.retain(|_, b| {
            now_ms.saturating_sub(b.bundle.generated_at) <= PREKEY_STORE_BUNDLE_MAX_AGE_MS
        });
        before.saturating_sub(self.bundles.len())
    }

    /// Deferred-load merge from durable storage: drops entries missing a non-zero
    /// `signing_public_key`, drops expired bundles, preserves fresher bundles + carryover,
    /// and enforces `max_peers (200)`.
    pub fn merge_durable(&mut self, durable: Vec<StoredPeerPrekeyBundle>, now_ms: u64) {
        self.prune_expired(now_ms);
        for d in durable {
            if d.signing_public_key == [0u8; 32]
                || d.bundle.validate().is_err()
                || d.bundle.noise_static_public_key != d.noise_static_key
                || now_ms.saturating_sub(d.bundle.generated_at) > PREKEY_STORE_BUNDLE_MAX_AGE_MS
            {
                continue;
            }
            match self.bundles.get_mut(&d.noise_static_key) {
                None => {
                    self.bundles.insert(d.noise_static_key, d);
                }
                Some(live) => {
                    if live.signing_public_key != d.signing_public_key {
                        // Prefer fresher generated_at when signing key differs.
                        if d.bundle.generated_at > live.bundle.generated_at {
                            *live = d;
                        }
                    } else if d.bundle.generated_at > live.bundle.generated_at {
                        // Durable bundle is newer: carry over matching live consumption!
                        let mut merged = d;
                        for &uid in &live.used_ids {
                            if let Some(lp) = live.bundle.prekeys.iter().find(|p| p.id == uid) {
                                if merged
                                    .bundle
                                    .prekeys
                                    .iter()
                                    .any(|mp| mp.id == lp.id && mp.public_key == lp.public_key)
                                    && !merged.used_ids.contains(&uid)
                                {
                                    merged.used_ids.push(uid);
                                }
                            }
                        }
                        for (mid, &pid) in &live.assignments {
                            if let Some(lp) = live.bundle.prekeys.iter().find(|p| p.id == pid) {
                                if merged
                                    .bundle
                                    .prekeys
                                    .iter()
                                    .any(|mp| mp.id == lp.id && mp.public_key == lp.public_key)
                                {
                                    merged.assignments.entry(mid.clone()).or_insert(pid);
                                }
                            }
                        }
                        *live = merged;
                    } else {
                        // Live bundle is same or newer: merge matching durable consumption!
                        for &uid in &d.used_ids {
                            if let Some(dp) = d.bundle.prekeys.iter().find(|p| p.id == uid) {
                                if live
                                    .bundle
                                    .prekeys
                                    .iter()
                                    .any(|lp| lp.id == dp.id && lp.public_key == dp.public_key)
                                    && !live.used_ids.contains(&uid)
                                {
                                    live.used_ids.push(uid);
                                }
                            }
                        }
                        for (mid, &pid) in &d.assignments {
                            if let Some(dp) = d.bundle.prekeys.iter().find(|p| p.id == pid) {
                                if live
                                    .bundle
                                    .prekeys
                                    .iter()
                                    .any(|lp| lp.id == dp.id && lp.public_key == dp.public_key)
                                {
                                    live.assignments.entry(mid.clone()).or_insert(pid);
                                }
                            }
                        }
                    }
                }
            }
        }
        self.evict_lru_if_needed();
    }

    fn evict_lru_if_needed(&mut self) {
        while self.bundles.len() > self.max_peers {
            let victim = self
                .bundles
                .iter()
                .min_by_key(|(k, v)| (v.updated_at_ms, *k))
                .map(|(&k, _)| k);
            let Some(k) = victim else {
                break;
            };
            self.bundles.remove(&k);
        }
    }
}

// ---------------------------------------------------------------------------
// PendingPrekeyBundleQueue (Cap 64, Latest Per Owner Awaiting 0x21 Auth)
// ---------------------------------------------------------------------------

/// Bundles kept per owner. A pending bundle is unauthenticated, so a forged one must not displace
/// the owner's genuine one.
pub const PREKEY_PENDING_MAX_PER_OWNER: usize = 4;

#[derive(Debug, Clone)]
pub struct PendingPrekeyBundleQueue {
    capacity: usize,
    entries: HashMap<[u8; 32], Vec<PrekeyBundle>>,
    order: VecDeque<[u8; 32]>,
}

impl Default for PendingPrekeyBundleQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl PendingPrekeyBundleQueue {
    pub fn new() -> Self {
        Self::with_capacity(PREKEY_PENDING_QUEUE_CAP)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Number of owners with at least one pending bundle.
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

    /// Buffers `bundle` until its owner's signing key is known. Keeps up to
    /// `PREKEY_PENDING_MAX_PER_OWNER` distinct bundles per owner, dropping the earliest received,
    /// and evicts the oldest owner past `capacity (64)`. Bundles that
    /// [`PrekeyBundleStore::store_verified_bundle`] would refuse for their date are not queued.
    pub fn push(&mut self, bundle: PrekeyBundle, now_ms: u64) -> bool {
        if bundle.validate().is_err()
            || bundle.generated_at > now_ms.saturating_add(PREKEY_MAX_FUTURE_SKEW_MS)
            || now_ms.saturating_sub(bundle.generated_at) > PREKEY_STORE_BUNDLE_MAX_AGE_MS
        {
            return false;
        }
        let owner = bundle.noise_static_public_key;
        if let Some(pending) = self.entries.get_mut(&owner) {
            if pending.contains(&bundle) {
                return false;
            }
            if pending.len() >= PREKEY_PENDING_MAX_PER_OWNER {
                pending.remove(0);
            }
            pending.push(bundle);
            return true;
        }
        while self.entries.len() >= self.capacity {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(owner, vec![bundle]);
        self.order.push_back(owner);
        true
    }

    /// Removes and returns every bundle pending for `owner`, newest `generated_at` first. The
    /// caller must verify each signature and store the first valid one.
    pub fn take_for_owner(&mut self, owner: &[u8; 32]) -> Vec<PrekeyBundle> {
        let Some(mut pending) = self.entries.remove(owner) else {
            return Vec::new();
        };
        self.order.retain(|k| k != owner);
        compact_sort_unstable_by(&mut pending, |a, b| b.generated_at.cmp(&a.generated_at));
        pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_kp(seed: u8) -> ([u8; 32], [u8; 32]) {
        ([seed; 32], [seed.wrapping_add(100); 32])
    }

    #[test]
    fn local_prekey_store_lifecycle_clock_skew_reset_and_snapshot() {
        let mut store = LocalPrekeyStore::new();
        let mut counter = 1u8;
        let now = 1_000_000u64;

        // Initial replenish creates 8 keys and bumps generated_at_ms.
        assert!(store.replenish_if_needed(now, || {
            counter = counter.wrapping_add(1);
            Some(fake_kp(counter))
        }));
        assert_eq!(store.unconsumed_count(), PREKEY_BATCH_SIZE);
        let gen1 = store.generated_at_ms();
        assert_eq!(gen1, now);

        // Consuming key 1 is idempotent and monotonically bumps generated_at_ms even at same timestamp!
        assert!(store.mark_consumed(1, now));
        assert_eq!(store.generated_at_ms(), now + 1);
        assert!(!store.mark_consumed(1, now + 5_000)); // idempotent, doesn't reset 48h clock!
        assert!(store
            .private_key_for(1, now + PREKEY_CONSUMED_GRACE_MS - 1)
            .is_some());
        assert!(store
            .private_key_for(1, now + PREKEY_CONSUMED_GRACE_MS)
            .is_none());

        // Backward clock jump > 5 minutes MUST expire consumed key immediately (never pin forever!).
        assert!(store
            .private_key_for(1, now - PREKEY_MAX_FUTURE_SKEW_MS - 1)
            .is_none());
        // Small skew <= 5 minutes still works.
        assert!(store
            .private_key_for(1, now - PREKEY_MAX_FUTURE_SKEW_MS)
            .is_some());

        // Consume 4 more -> 3 remaining (<= threshold 3) triggers replenish back to 8.
        for id in 2..=5 {
            assert!(store.mark_consumed(id, now + 10));
        }
        assert_eq!(store.unconsumed_count(), 3);
        assert!(store.replenish_if_needed(now + 20, || {
            counter = counter.wrapping_add(1);
            Some(fake_kp(counter))
        }));
        assert_eq!(store.unconsumed_count(), PREKEY_BATCH_SIZE);

        // Snapshot export -> import roundtrip preserves next_id >= max_id + 1.
        let snap = store.export_snapshot_json().unwrap();
        let restored = LocalPrekeyStore::import_snapshot_json(&snap, |priv_k| {
            Some([priv_k[0].wrapping_add(100); 32])
        })
        .unwrap();
        assert_eq!(restored.unconsumed_count(), PREKEY_BATCH_SIZE);
        assert!(restored.next_id() > 13);

        // Reset clamps adversarial far-future floor to now + 299s.
        assert!(
            store.reset_and_regenerate(Some(now + 10_000_000), now + 100, || {
                counter = counter.wrapping_add(1);
                Some(fake_kp(counter))
            })
        );
        assert_eq!(store.unconsumed_count(), PREKEY_BATCH_SIZE);
        assert!(store.generated_at_ms() <= now + 100 + PREKEY_RESET_FLOOR_OFFSET_MS);
    }

    #[test]
    fn remote_prekey_bundle_store_carryover_key_pin_and_pending_queue() {
        let owner = [0x11; 32];
        let sign1 = [0x22; 32];
        let sign2 = [0x33; 32];
        let now = 5_000_000u64;

        let b1 = PrekeyBundle {
            noise_static_public_key: owner,
            prekeys: vec![
                PrekeyEntry {
                    id: 10,
                    public_key: [10; 32],
                },
                PrekeyEntry {
                    id: 5,
                    public_key: [5; 32],
                },
            ],
            generated_at: now,
            signature: [0xAB; 64],
        };
        let mut store = PrekeyBundleStore::new();
        assert_eq!(
            store.store_verified_bundle(b1.clone(), sign1, now),
            PrekeyBundleStoreOutcome::Stored
        );

        // Assign selects lowest unused ID (5) and is idempotent for "m1".
        let assigned1 = store.assign_prekey("m1", &owner, now + 10).unwrap();
        assert_eq!(assigned1.id, 5);
        assert_eq!(store.assign_prekey("m1", &owner, now + 20).unwrap().id, 5);

        // Newer bundle with same signing key carries over used ID 5 (same pubkey), adds ID 12.
        let b2 = PrekeyBundle {
            noise_static_public_key: owner,
            prekeys: vec![
                PrekeyEntry {
                    id: 5,
                    public_key: [5; 32],
                },
                PrekeyEntry {
                    id: 10,
                    public_key: [99; 32],
                }, // rotated pubkey -> fresh!
                PrekeyEntry {
                    id: 12,
                    public_key: [12; 32],
                },
            ],
            generated_at: now + 100,
            signature: [0xCD; 64],
        };
        assert_eq!(
            store.store_verified_bundle(b2, sign1, now + 100),
            PrekeyBundleStoreOutcome::Stored
        );
        // "m2" skips carried-over ID 5 and picks lowest unused ID 10!
        assert_eq!(store.assign_prekey("m2", &owner, now + 110).unwrap().id, 10);

        // Noise 0x21 key-pin invalidation drops bundle if signing key differs!
        assert!(!store.invalidate_unless_signed_by(&owner, &sign1));
        assert!(store.invalidate_unless_signed_by(&owner, &sign2));
        assert!(store.is_empty());

        // A forged pending bundle with the newest date does not displace the genuine one.
        let mut pq = PendingPrekeyBundleQueue::with_capacity(2);
        assert!(pq.push(b1.clone(), now));
        assert!(!pq.push(b1.clone(), now)); // duplicate
        let mut forged = b1.clone();
        forged.generated_at = now + PREKEY_MAX_FUTURE_SKEW_MS;
        forged.signature = [0xEE; 64];
        assert!(pq.push(forged.clone(), now));
        assert_eq!(pq.take_for_owner(&owner), vec![forged.clone(), b1.clone()]);
        assert!(pq.is_empty() && pq.take_for_owner(&owner).is_empty());

        // Dates the bundle store would refuse are not queued.
        forged.generated_at += 1;
        assert!(!pq.push(forged, now));
        assert!(!pq.push(
            b1.clone(),
            b1.generated_at + PREKEY_STORE_BUNDLE_MAX_AGE_MS + 1
        ));

        // Bounded per owner and in owners.
        for i in 0..10u8 {
            let mut b = b1.clone();
            b.signature = [i; 64];
            assert!(pq.push(b, now));
        }
        assert_eq!(
            pq.take_for_owner(&owner).len(),
            PREKEY_PENDING_MAX_PER_OWNER
        );
        for i in 0..5u8 {
            let mut b = b1.clone();
            b.noise_static_public_key = [i + 1; 32];
            assert!(pq.push(b, now));
        }
        assert_eq!(pq.len(), 2);
        assert_eq!(pq.take_for_owner(&[5; 32]).len(), 1);
    }

    #[test]
    fn snapshots_use_the_ios_schema_and_older_ones_still_load() {
        let derive = |k: &[u8; 32]| Some([k[0].wrapping_add(100); 32]);
        let key = BASE64_STANDARD.encode([7u8; 32]);
        // 2026-01-01T00:00:00Z and one hour later, as Swift's JSONEncoder writes them.
        let ios = format!(
            r#"{{"records":[{{"id":0,"privateKey":"{key}","createdAt":788918400}},
                {{"id":1,"privateKey":"{key}","createdAt":788918400.5,"consumedAt":788922000.25}}],
                "nextID":9,"generatedAt":1767225600000}}"#
        );
        let store = LocalPrekeyStore::import_snapshot_json(ios.as_bytes(), derive).unwrap();
        let created = 1_767_225_600_000u64;
        assert_eq!(store.next_id(), 9);
        assert_eq!(store.generated_at_ms(), created);
        assert_eq!(store.records[0].created_at_ms, created);
        assert_eq!(store.records[1].created_at_ms, created + 500);
        assert_eq!(store.records[1].consumed_at_ms, Some(created + 3_600_250));
        assert!(store.private_key_for(0, created + 1_000).is_some());

        let exported = store.export_snapshot_json().unwrap();
        let json: Value = serde_json::from_slice(&exported).unwrap();
        assert_eq!(json["nextID"], 9);
        assert_eq!(json["records"][1]["consumedAt"], 788_922_000.25);
        let again = LocalPrekeyStore::import_snapshot_json(&exported, derive).unwrap();
        assert_eq!(again.records, store.records);

        let old = format!(
            r#"{{"nextId":4,"generatedAt":5,"records":[{{"id":3,"privateKey":"{key}","createdAt":{created},"consumedAt":{created}}}]}}"#
        );
        let old = LocalPrekeyStore::import_snapshot_json(old.as_bytes(), derive).unwrap();
        assert_eq!(old.next_id(), 4);
        assert_eq!(old.records[0].created_at_ms, created);

        for bad in ["-1e300", "1e300", r#""x""#] {
            let json = format!(
                r#"{{"nextID":1,"generatedAt":1,"records":[{{"id":0,"privateKey":"{key}","createdAt":{bad}}}]}}"#
            );
            assert!(LocalPrekeyStore::import_snapshot_json(json.as_bytes(), derive).is_err());
        }
    }
}
