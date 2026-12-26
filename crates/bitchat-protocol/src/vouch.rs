//! 1-hop Web-of-Trust vouch store, outbound batch exchange scheduler, and unified
//! `TrustLevel` / `FeedAuthorTrust` evaluation.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use bitchat_wire::{
    is_lowercase_hex_64, vouch_is_expired, PeerCapabilities, VOUCH_BATCH_INTERVAL_MS,
    VOUCH_MAX_AGE_MS, VOUCH_MAX_BATCH_COUNT, VOUCH_MAX_VOUCHERS_PER_VOUCHEE,
};

/// Local peer trust ladder (`Unknown < Casual < Vouched < Trusted < Verified`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrustLevel {
    Unknown,
    Casual,
    Vouched,
    Trusted,
    Verified,
}

impl TrustLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Casual => "casual",
            Self::Vouched => "vouched",
            Self::Trusted => "trusted",
            Self::Verified => "verified",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "casual" => Self::Casual,
            "vouched" => Self::Vouched,
            "trusted" => Self::Trusted,
            "verified" => Self::Verified,
            _ => Self::Unknown,
        }
    }
}

/// Unified Place Feed author trust classification supporting both iOS Web-of-Trust
/// (`Verified` / `Vouched`) and Android favorite-contact trust (`Verified` / `Favorite`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FeedAuthorTrust {
    None,
    Favorite,
    Vouched { voucher_count: u32 },
    Verified,
}

impl FeedAuthorTrust {
    const fn rank(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Favorite => 1,
            Self::Vouched { .. } => 2,
            Self::Verified => 3,
        }
    }

    /// True if the author carries any trust tier (`Verified`, `Vouched`, or `Favorite`).
    pub const fn is_trusted(self) -> bool {
        !matches!(self, Self::None)
    }

    /// True iff the author is backed by direct in-person verification or a valid 1-hop vouch.
    pub const fn is_physically_trusted(self) -> bool {
        matches!(self, Self::Verified | Self::Vouched { .. })
    }
}

impl Ord for FeedAuthorTrust {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.rank().cmp(&other.rank()) {
            Ordering::Equal => match (*self, *other) {
                (Self::Vouched { voucher_count: a }, Self::Vouched { voucher_count: b }) => {
                    a.cmp(&b)
                }
                _ => Ordering::Equal,
            },
            ord => ord,
        }
    }
}

impl PartialOrd for FeedAuthorTrust {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Resolves unified [`FeedAuthorTrust`] with deterministic precedence:
/// `Verified > Vouched { voucher_count > 0 } > Favorite (when include_favorite) > None`.
pub const fn resolve_feed_author_trust(
    is_verified: bool,
    valid_voucher_count: u32,
    is_favorite: bool,
    include_favorite: bool,
) -> FeedAuthorTrust {
    if is_verified {
        FeedAuthorTrust::Verified
    } else if valid_voucher_count > 0 {
        FeedAuthorTrust::Vouched {
            voucher_count: valid_voucher_count,
        }
    } else if include_favorite && is_favorite {
        FeedAuthorTrust::Favorite
    } else {
        FeedAuthorTrust::None
    }
}

/// Stored 1-hop vouch record for a vouchee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VouchRecord {
    pub voucher_fingerprint: String,
    pub timestamp_ms: u64,
}

/// Cryptographically verified attestation entry ready to apply to [`VouchStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VouchBatchEntry {
    pub vouchee_fingerprint: String,
    pub vouchee_signing_key: [u8; 32],
    pub timestamp_ms: u64,
}

/// Candidate directly-verified peer considered for outbound vouch batch exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VouchVerifiedCandidate {
    pub fingerprint: String,
    pub signing_key: [u8; 32],
    pub verified_at_ms: Option<u64>,
}

/// Summary returned when applying a verified inbound vouch batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VouchApplyOutcome {
    pub accepted_count: usize,
    /// `(vouchee_fingerprint, vouchee_signing_key)` pairs newly gap-filled into
    /// `authenticated_signing_keys` (never overwrites an existing authenticated key).
    pub newly_bound_signing_keys: Vec<(String, [u8; 32])>,
}

/// Sans-I/O 1-hop Web-of-Trust vouch store and outbound exchange policy engine.
///
/// Key security invariants:
/// - Strictly 1-hop: only directly verified fingerprints may give or receive vouch batches.
/// - Read-time revocation without cascade deletion: unverifying a voucher immediately
///   invalidates their vouches on read while preserving records so re-verifying restores them.
/// - Fill-a-gap signing-key binding: binds `vouchee_signing_key` only when no authenticated
///   signing key is recorded yet, and rejects any attestation conflicting with an existing key.
#[derive(Debug, Clone, Default)]
pub struct VouchStore {
    verified_fingerprints: HashSet<String>,
    /// Directly Noise-authenticated signing keys set via `set_authenticated_signing_key`.
    authenticated_signing_keys: HashMap<String, [u8; 32]>,
    /// Signing keys attested per `(vouchee_fp, voucher_fp)` so revoking or expiring a voucher
    /// immediately stops their attestation from pinning or poisoning the vouchee's key.
    vouch_signing_keys: HashMap<(String, String), [u8; 32]>,
    vouches_by_vouchee: HashMap<String, Vec<VouchRecord>>,
    last_batch_sent_ms: HashMap<String, u64>,
}

fn normalize_fp(fp: &str) -> Option<String> {
    let lower = fp.trim().to_ascii_lowercase();
    if is_lowercase_hex_64(&lower) {
        Some(lower)
    } else {
        None
    }
}

impl VouchStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_verified(&mut self, fingerprint: &str, verified: bool) -> bool {
        let Some(fp) = normalize_fp(fingerprint) else {
            return false;
        };
        if verified {
            self.verified_fingerprints.insert(fp);
        } else {
            self.verified_fingerprints.remove(&fp);
        }
        true
    }

    pub fn is_verified(&self, fingerprint: &str) -> bool {
        normalize_fp(fingerprint).is_some_and(|fp| self.verified_fingerprints.contains(&fp))
    }

    pub fn set_authenticated_signing_key(
        &mut self,
        fingerprint: &str,
        signing_key: [u8; 32],
    ) -> bool {
        let Some(fp) = normalize_fp(fingerprint) else {
            return false;
        };
        self.authenticated_signing_keys.insert(fp, signing_key);
        true
    }

    pub fn authenticated_signing_key(&self, fingerprint: &str) -> Option<[u8; 32]> {
        let fp = normalize_fp(fingerprint)?;
        if let Some(direct) = self.authenticated_signing_keys.get(&fp) {
            return Some(*direct);
        }
        let records = self.vouches_by_vouchee.get(&fp)?;
        for rec in records {
            if rec.voucher_fingerprint != fp
                && self
                    .verified_fingerprints
                    .contains(&rec.voucher_fingerprint)
            {
                if let Some(sk) = self
                    .vouch_signing_keys
                    .get(&(fp.clone(), rec.voucher_fingerprint.clone()))
                {
                    return Some(*sk);
                }
            }
        }
        None
    }

    fn active_signing_key_at(&self, vouchee_fp: &str, now_ms: u64) -> Option<[u8; 32]> {
        if let Some(direct) = self.authenticated_signing_keys.get(vouchee_fp) {
            return Some(*direct);
        }
        let records = self.vouches_by_vouchee.get(vouchee_fp)?;
        for rec in records {
            if rec.voucher_fingerprint != vouchee_fp
                && self
                    .verified_fingerprints
                    .contains(&rec.voucher_fingerprint)
                && now_ms.saturating_sub(rec.timestamp_ms) <= VOUCH_MAX_AGE_MS
                && !vouch_is_expired(rec.timestamp_ms, now_ms)
            {
                if let Some(sk) = self
                    .vouch_signing_keys
                    .get(&(vouchee_fp.to_string(), rec.voucher_fingerprint.clone()))
                {
                    return Some(*sk);
                }
            }
        }
        None
    }

    /// Applies cryptographically verified vouch entries received from `voucher_fingerprint`.
    pub fn record_verified_vouches(
        &mut self,
        voucher_fingerprint: &str,
        entries: &[VouchBatchEntry],
        now_ms: u64,
    ) -> VouchApplyOutcome {
        let mut outcome = VouchApplyOutcome {
            accepted_count: 0,
            newly_bound_signing_keys: Vec::new(),
        };
        let Some(voucher_fp) = normalize_fp(voucher_fingerprint) else {
            return outcome;
        };
        // Strictly 1-hop: unverified or vouched peers cannot vouch for third parties.
        if !self.verified_fingerprints.contains(&voucher_fp) {
            return outcome;
        }

        for entry in entries {
            let Some(vouchee_fp) = normalize_fp(&entry.vouchee_fingerprint) else {
                continue;
            };
            if vouchee_fp == voucher_fp {
                continue;
            }
            if self.verified_fingerprints.contains(&vouchee_fp) {
                continue;
            }
            if vouch_is_expired(entry.timestamp_ms, now_ms) {
                continue;
            }
            let existing_active_key = self.active_signing_key_at(&vouchee_fp, now_ms);
            if let Some(existing_key) = existing_active_key {
                if existing_key != entry.vouchee_signing_key {
                    continue;
                }
            }

            // If no direct/live-vouch key is active, clear any stale revoked/expired vouch
            // attestations that recorded a conflicting signing key for this vouchee.
            if existing_active_key.is_none() {
                if let Some(list) = self.vouches_by_vouchee.get_mut(&vouchee_fp) {
                    let vouchee_key = &vouchee_fp;
                    let vouch_keys = &mut self.vouch_signing_keys;
                    list.retain(|r| {
                        let k = (vouchee_key.clone(), r.voucher_fingerprint.clone());
                        if let Some(old_sk) = vouch_keys.get(&k) {
                            if *old_sk != entry.vouchee_signing_key {
                                vouch_keys.remove(&k);
                                return false;
                            }
                        }
                        true
                    });
                }
            }

            let verified = &self.verified_fingerprints;
            let list = self
                .vouches_by_vouchee
                .entry(vouchee_fp.clone())
                .or_default();
            if let Some(existing) = list
                .iter_mut()
                .find(|r| r.voucher_fingerprint == voucher_fp)
            {
                existing.timestamp_ms = existing.timestamp_ms.max(entry.timestamp_ms);
            } else {
                list.push(VouchRecord {
                    voucher_fingerprint: voucher_fp.clone(),
                    timestamp_ms: entry.timestamp_ms,
                });
            }
            // Keep currently valid (verified & non-expired) vouchers ahead of revoked/expired
            // entries so revoked vouchers can never evict live ones at the 8-voucher cap.
            bitchat_wire::compact_sort_unstable_by(list, |a, b| {
                let a_live = verified.contains(&a.voucher_fingerprint)
                    && now_ms.saturating_sub(a.timestamp_ms) <= VOUCH_MAX_AGE_MS
                    && !vouch_is_expired(a.timestamp_ms, now_ms);
                let b_live = verified.contains(&b.voucher_fingerprint)
                    && now_ms.saturating_sub(b.timestamp_ms) <= VOUCH_MAX_AGE_MS
                    && !vouch_is_expired(b.timestamp_ms, now_ms);
                b_live
                    .cmp(&a_live)
                    .then_with(|| Self::cmp_vouch_record(a, b))
            });
            if list.len() > VOUCH_MAX_VOUCHERS_PER_VOUCHEE {
                for dropped in list.drain(VOUCH_MAX_VOUCHERS_PER_VOUCHEE..) {
                    self.vouch_signing_keys
                        .remove(&(vouchee_fp.clone(), dropped.voucher_fingerprint));
                }
            }

            // Bind key only if this voucher survived the top-8 retention cap.
            if !list.iter().any(|r| r.voucher_fingerprint == voucher_fp) {
                continue;
            }
            self.vouch_signing_keys.insert(
                (vouchee_fp.clone(), voucher_fp.clone()),
                entry.vouchee_signing_key,
            );
            outcome.accepted_count += 1;
            if existing_active_key.is_none() {
                outcome
                    .newly_bound_signing_keys
                    .push((vouchee_fp, entry.vouchee_signing_key));
            }
        }
        outcome
    }

    /// Returns currently valid vouches for `vouchee_fingerprint` at `now_ms`.
    /// Read-time filter enforces live voucher verification and 30-day expiry without deleting records.
    pub fn valid_vouchers(&self, vouchee_fingerprint: &str, now_ms: u64) -> Vec<VouchRecord> {
        let Some(vouchee_fp) = normalize_fp(vouchee_fingerprint) else {
            return Vec::new();
        };
        let Some(records) = self.vouches_by_vouchee.get(&vouchee_fp) else {
            return Vec::new();
        };
        records
            .iter()
            .filter(|r| {
                r.voucher_fingerprint != vouchee_fp
                    && self.verified_fingerprints.contains(&r.voucher_fingerprint)
                    && now_ms.saturating_sub(r.timestamp_ms) <= VOUCH_MAX_AGE_MS
                    && !vouch_is_expired(r.timestamp_ms, now_ms)
            })
            .cloned()
            .collect()
    }

    pub fn valid_voucher_count(&self, vouchee_fingerprint: &str, now_ms: u64) -> u32 {
        self.valid_vouchers(vouchee_fingerprint, now_ms).len() as u32
    }

    /// True iff `fingerprint` is NOT directly verified AND has at least one valid 1-hop vouch.
    pub fn is_vouched(&self, fingerprint: &str, now_ms: u64) -> bool {
        let Some(fp) = normalize_fp(fingerprint) else {
            return false;
        };
        if self.verified_fingerprints.contains(&fp) {
            return false;
        }
        !self.valid_vouchers(&fp, now_ms).is_empty()
    }

    /// Resolves unified [`FeedAuthorTrust`] for `fingerprint` at `now_ms`.
    pub fn resolve_author_trust(
        &self,
        fingerprint: &str,
        is_favorite: bool,
        include_favorite: bool,
        now_ms: u64,
    ) -> FeedAuthorTrust {
        let verified = self.is_verified(fingerprint);
        let voucher_count = if verified {
            0
        } else {
            self.valid_voucher_count(fingerprint, now_ms)
        };
        resolve_feed_author_trust(verified, voucher_count, is_favorite, include_favorite)
    }

    /// Selects up to `VOUCH_MAX_BATCH_COUNT` (16) directly-verified peers to vouch for when
    /// sending an outbound `NoisePayloadType::Vouch` batch to `target_peer_fingerprint`.
    ///
    /// Gates:
    /// 1. `target_peer_fingerprint` must be directly verified.
    /// 2. Race-tolerant capability gate: skips ONLY when `target_peer_caps_raw != 0` and
    ///    `PeerCapabilities::VOUCH` is absent.
    /// 3. 24-hour per-peer rate limit (`VOUCH_BATCH_INTERVAL_MS`).
    /// 4. Excludes `target_peer_fingerprint`, deduplicates, and sorts by
    ///    `(verified_at_ms.unwrap_or(0), fingerprint)` descending.
    pub fn select_outbound_batch_candidates(
        &self,
        target_peer_fingerprint: &str,
        target_peer_caps_raw: u64,
        candidates: &[VouchVerifiedCandidate],
        now_ms: u64,
    ) -> Vec<VouchVerifiedCandidate> {
        let Some(target_fp) = normalize_fp(target_peer_fingerprint) else {
            return Vec::new();
        };
        if !self.verified_fingerprints.contains(&target_fp) {
            return Vec::new();
        }
        let caps = PeerCapabilities(target_peer_caps_raw);
        if caps.0 != 0 && !caps.contains(PeerCapabilities::VOUCH) {
            return Vec::new();
        }
        if let Some(&last_ms) = self.last_batch_sent_ms.get(&target_fp) {
            if now_ms < last_ms || (now_ms - last_ms) < VOUCH_BATCH_INTERVAL_MS {
                return Vec::new();
            }
        }

        let mut deduped: HashMap<String, VouchVerifiedCandidate> = HashMap::new();
        for c in candidates {
            let Some(fp) = normalize_fp(&c.fingerprint) else {
                continue;
            };
            if fp == target_fp || !self.verified_fingerprints.contains(&fp) {
                continue;
            }
            deduped
                .entry(fp.clone())
                .and_modify(|existing| {
                    if c.verified_at_ms.unwrap_or(0) > existing.verified_at_ms.unwrap_or(0) {
                        *existing = VouchVerifiedCandidate {
                            fingerprint: fp.clone(),
                            signing_key: c.signing_key,
                            verified_at_ms: c.verified_at_ms,
                        };
                    }
                })
                .or_insert_with(|| VouchVerifiedCandidate {
                    fingerprint: fp,
                    signing_key: c.signing_key,
                    verified_at_ms: c.verified_at_ms,
                });
        }

        let mut selected: Vec<VouchVerifiedCandidate> = deduped.into_values().collect();
        bitchat_wire::compact_sort_unstable_by(&mut selected, |a, b| {
            b.verified_at_ms
                .unwrap_or(0)
                .cmp(&a.verified_at_ms.unwrap_or(0))
                .then_with(|| b.fingerprint.cmp(&a.fingerprint))
        });
        selected.truncate(VOUCH_MAX_BATCH_COUNT);
        selected
    }

    /// Stamps `last_batch_sent_ms[target_peer_fingerprint] = now_ms` after a non-empty batch is sent.
    pub fn mark_batch_sent(&mut self, target_peer_fingerprint: &str, now_ms: u64) -> bool {
        let Some(fp) = normalize_fp(target_peer_fingerprint) else {
            return false;
        };
        self.last_batch_sent_ms.insert(fp, now_ms);
        true
    }

    /// Exports all stored vouches `(vouchee_fingerprint, records)` for host persistence.
    pub fn export_vouches(&self) -> Vec<(String, Vec<VouchRecord>)> {
        let mut out: Vec<_> = self
            .vouches_by_vouchee
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut out, |a, b| a.0.cmp(&b.0));
        out
    }

    /// Imports persisted vouches without overwriting newer records.
    pub fn import_vouches(&mut self, rows: &[(String, Vec<VouchRecord>)]) {
        for (raw_vouchee, records) in rows {
            let Some(vouchee_fp) = normalize_fp(raw_vouchee) else {
                continue;
            };
            let list = self
                .vouches_by_vouchee
                .entry(vouchee_fp.clone())
                .or_default();
            for rec in records {
                let Some(voucher_fp) = normalize_fp(&rec.voucher_fingerprint) else {
                    continue;
                };
                if voucher_fp == vouchee_fp {
                    continue;
                }
                if let Some(existing) = list
                    .iter_mut()
                    .find(|r| r.voucher_fingerprint == voucher_fp)
                {
                    existing.timestamp_ms = existing.timestamp_ms.max(rec.timestamp_ms);
                } else {
                    list.push(VouchRecord {
                        voucher_fingerprint: voucher_fp,
                        timestamp_ms: rec.timestamp_ms,
                    });
                }
            }
            bitchat_wire::compact_sort_unstable_by(list, Self::cmp_vouch_record);
            list.truncate(VOUCH_MAX_VOUCHERS_PER_VOUCHEE);
        }
    }

    pub fn clear(&mut self) {
        self.verified_fingerprints.clear();
        self.authenticated_signing_keys.clear();
        self.vouch_signing_keys.clear();
        self.vouches_by_vouchee.clear();
        self.last_batch_sent_ms.clear();
    }

    fn cmp_vouch_record(a: &VouchRecord, b: &VouchRecord) -> std::cmp::Ordering {
        b.timestamp_ms
            .cmp(&a.timestamp_ms)
            .then_with(|| b.voucher_fingerprint.cmp(&a.voucher_fingerprint))
    }
}

/// Result of resolving local Web-of-Trust status for a Nostr author via:
/// `nostr_pubkey -> favorites_noise_key -> route_noise_key -> sha256_fp -> VouchStore::trust_level`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalWotTrustResolution {
    pub trust_level: TrustLevel,
    pub resolved_fingerprint: Option<String>,
    pub resolved_noise_key_hex: Option<String>,
}

/// Resolves a Nostr author's local Web-of-Trust level by looking up their Noise static public key
/// first from mutual favorites, falling back to `NostrPeerRouteStore`, computing its SHA-256
/// fingerprint, and querying `vouch_store` (verified > vouched > unverified).
pub fn resolve_local_wot_trust(
    favorites_noise_key: Option<&[u8; 32]>,
    route_noise_key: Option<&[u8; 32]>,
    vouch_store: &VouchStore,
    now_ms: u64,
) -> LocalWotTrustResolution {
    let Some(noise_key) = favorites_noise_key.or(route_noise_key) else {
        return LocalWotTrustResolution {
            trust_level: TrustLevel::Unknown,
            resolved_fingerprint: None,
            resolved_noise_key_hex: None,
        };
    };
    let fp = bitchat_wire::public_key_fingerprint_hex(noise_key);
    let trust_level = if vouch_store.is_verified(&fp) {
        TrustLevel::Verified
    } else if vouch_store.is_vouched(&fp, now_ms) {
        TrustLevel::Vouched
    } else {
        TrustLevel::Unknown
    };
    LocalWotTrustResolution {
        trust_level,
        resolved_fingerprint: Some(fp),
        resolved_noise_key_hex: Some(hex::encode(noise_key)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    #[test]
    fn vouch_store_one_hop_revocation_restore_and_key_binding() {
        let mut store = VouchStore::new();
        let alice = fp('a');
        let bob = fp('b');
        let carol = fp('c');
        let bob_sk = [0x22; 32];
        let fake_sk = [0x99; 32];
        let t0 = 10_000_000_000u64;

        // Unverified Alice cannot vouch for Bob.
        let r0 = store.record_verified_vouches(
            &alice,
            &[VouchBatchEntry {
                vouchee_fingerprint: bob.clone(),
                vouchee_signing_key: bob_sk,
                timestamp_ms: t0,
            }],
            t0,
        );
        assert_eq!(r0.accepted_count, 0);
        assert!(!store.is_vouched(&bob, t0));

        // Direct verify Alice -> vouch accepted and Bob's signing key gap-filled.
        store.set_verified(&alice, true);
        let r1 = store.record_verified_vouches(
            &alice,
            &[
                VouchBatchEntry {
                    vouchee_fingerprint: alice.clone(), // self-vouch rejected
                    vouchee_signing_key: [0x11; 32],
                    timestamp_ms: t0,
                },
                VouchBatchEntry {
                    vouchee_fingerprint: bob.clone(),
                    vouchee_signing_key: bob_sk,
                    timestamp_ms: t0,
                },
            ],
            t0,
        );
        assert_eq!(r1.accepted_count, 1);
        assert_eq!(r1.newly_bound_signing_keys, vec![(bob.clone(), bob_sk)]);
        assert!(store.is_vouched(&bob, t0));
        assert_eq!(
            store.resolve_author_trust(&bob, false, true, t0),
            FeedAuthorTrust::Vouched { voucher_count: 1 }
        );

        // Strictly 1-hop: vouched Bob cannot vouch for Carol!
        let r_hop2 = store.record_verified_vouches(
            &bob,
            &[VouchBatchEntry {
                vouchee_fingerprint: carol.clone(),
                vouchee_signing_key: [0x33; 32],
                timestamp_ms: t0,
            }],
            t0,
        );
        assert_eq!(r_hop2.accepted_count, 0);
        assert!(!store.is_vouched(&carol, t0));

        // Conflicting signing key for Bob is rejected.
        let r_conflict = store.record_verified_vouches(
            &alice,
            &[VouchBatchEntry {
                vouchee_fingerprint: bob.clone(),
                vouchee_signing_key: fake_sk,
                timestamp_ms: t0 + 1000,
            }],
            t0 + 1000,
        );
        assert_eq!(r_conflict.accepted_count, 0);
        assert_eq!(store.authenticated_signing_key(&bob), Some(bob_sk));

        // Unverifying Alice revokes Bob on read WITHOUT deleting record; re-verifying restores!
        store.set_verified(&alice, false);
        assert!(!store.is_vouched(&bob, t0 + 2000));
        assert_eq!(
            store.resolve_author_trust(&bob, true, true, t0 + 2000),
            FeedAuthorTrust::Favorite
        );
        assert_eq!(
            store.resolve_author_trust(&bob, true, false, t0 + 2000),
            FeedAuthorTrust::None
        );

        store.set_verified(&alice, true);
        assert!(store.is_vouched(&bob, t0 + 2000));

        // Expires after 30 days.
        assert!(!store.is_vouched(&bob, t0 + VOUCH_MAX_AGE_MS + 1));
    }

    #[test]
    fn outbound_vouch_batch_candidate_selection_caps_sorts_and_rate_limits() {
        let mut store = VouchStore::new();
        let target = fp('0');
        store.set_verified(&target, true);

        let mut candidates = Vec::new();
        for i in 1..=20u8 {
            let f = format!("{:064x}", i);
            store.set_verified(&f, true);
            candidates.push(VouchVerifiedCandidate {
                fingerprint: f,
                signing_key: [i; 32],
                verified_at_ms: if i <= 2 { None } else { Some(i as u64 * 1000) },
            });
        }
        // Include target itself to verify exclusion.
        candidates.push(VouchVerifiedCandidate {
            fingerprint: target.clone(),
            signing_key: [0xee; 32],
            verified_at_ms: Some(999_999),
        });

        let t0 = 5_000_000_000u64;
        // Explicit non-empty caps WITHOUT VOUCH -> skipped.
        assert!(store
            .select_outbound_batch_candidates(
                &target,
                PeerCapabilities::PRIVATE_MEDIA.0,
                &candidates,
                t0
            )
            .is_empty());

        // Empty caps (race-tolerant) -> allowed, returns top 16 sorted descending by verified_at_ms.
        let batch = store.select_outbound_batch_candidates(&target, 0, &candidates, t0);
        assert_eq!(batch.len(), VOUCH_MAX_BATCH_COUNT);
        assert_eq!(batch[0].verified_at_ms, Some(20_000));
        assert_eq!(batch[15].verified_at_ms, Some(5_000));
        assert!(batch.iter().all(|c| c.fingerprint != target));

        // Rate limited for 24 hours after mark_batch_sent.
        assert!(store.mark_batch_sent(&target, t0));
        assert!(store
            .select_outbound_batch_candidates(
                &target,
                PeerCapabilities::VOUCH.0,
                &candidates,
                t0 + VOUCH_BATCH_INTERVAL_MS - 1
            )
            .is_empty());
        assert_eq!(
            store
                .select_outbound_batch_candidates(
                    &target,
                    PeerCapabilities::VOUCH.0,
                    &candidates,
                    t0 + VOUCH_BATCH_INTERVAL_MS
                )
                .len(),
            VOUCH_MAX_BATCH_COUNT
        );
    }

    #[test]
    fn feed_author_trust_total_ordering() {
        let levels = [
            FeedAuthorTrust::None,
            FeedAuthorTrust::Favorite,
            FeedAuthorTrust::Vouched { voucher_count: 1 },
            FeedAuthorTrust::Vouched { voucher_count: 3 },
            FeedAuthorTrust::Verified,
        ];
        for i in 0..levels.len() {
            for j in (i + 1)..levels.len() {
                assert!(levels[i] < levels[j]);
            }
        }
        assert!(!FeedAuthorTrust::None.is_trusted());
        assert!(FeedAuthorTrust::Favorite.is_trusted());
        assert!(!FeedAuthorTrust::Favorite.is_physically_trusted());
        assert!(FeedAuthorTrust::Vouched { voucher_count: 1 }.is_physically_trusted());
        assert!(FeedAuthorTrust::Verified.is_physically_trusted());
    }
}
