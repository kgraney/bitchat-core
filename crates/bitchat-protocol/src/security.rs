//! Direct-link Noise authentication state, dual-window Noise rate limiting,
//! packet security / announcement identity preflight, and HSTS-style private
//! media send admission policies.
//!
//! Shared across Android (`NoiseLinkAuthState.kt`, `AnnouncementIdentityValidator.kt`,
//! `SecurityManager.kt`, `PrivateMediaSecurity.kt`, `NoiseBridgePolicy.kt`) and iOS
//! (`BLELinkAuthState.swift`, `NoiseRateLimiter.swift`).

use std::collections::{HashMap, VecDeque};

use bitchat_wire::{
    short_peer_id_bytes, AnnouncementPacket, BitchatPacket, MessageType, BROADCAST_RECIPIENT_ID,
};

use crate::sync_engine::{ANNOUNCE_MAX_CLOCK_SKEW_MS, HISTORICAL_ANNOUNCE_MAX_AGE_MS};

/// Default minimum cooldown between Noise reconnect revalidation attempts on the same link (60 s).
pub const DEFAULT_LINK_REVALIDATION_RETRY_MS: u64 = 60_000;
/// Maximum future clock skew accepted for any mesh packet (10 minutes).
pub const PACKET_FUTURE_SKEW_MS: u64 = ANNOUNCE_MAX_CLOCK_SKEW_MS;
/// Symmetric clock-skew window accepted for `LEAVE` packets (5 minutes).
pub const LEAVE_CLOCK_SKEW_MS: u64 = 5 * 60 * 1_000;
/// Default sliding-window duration for Noise handshake rate limiting (60 s).
pub const DEFAULT_HANDSHAKE_RATE_WINDOW_MS: u64 = 60_000;
/// Default max global Noise handshakes per minute.
pub const DEFAULT_MAX_GLOBAL_HANDSHAKES_PER_WINDOW: usize = 100;
/// Default max per-peer Noise handshakes per minute.
pub const DEFAULT_MAX_PEER_HANDSHAKES_PER_WINDOW: usize = 10;
/// Default sliding-window duration for Noise encrypted-message rate limiting (1 s).
pub const DEFAULT_MESSAGE_RATE_WINDOW_MS: u64 = 1_000;
/// Default max global Noise messages per second.
pub const DEFAULT_MAX_GLOBAL_MESSAGES_PER_WINDOW: usize = 1_000;
/// Default max per-peer Noise messages per second.
pub const DEFAULT_MAX_PEER_MESSAGES_PER_WINDOW: usize = 100;

// ---------------------------------------------------------------------------
// Direct-Link Noise Authentication & Revalidation State
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct LinkOwner {
    peer_id: String,
    relay_address: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RevalidationAttempt {
    peer_id: String,
    timestamp_ms: u64,
}

/// Snapshot of an authenticated direct link owned by a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkOwnerRef {
    pub link_id: String,
    pub relay_address: String,
}

/// In-flight revalidation reservation returned by [`LinkAuthState::reserve_revalidation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevalidationReservation {
    pub link_id: String,
    pub peer_id: String,
    pub timestamp_ms: u64,
    pub previous_peer_id: Option<String>,
    pub previous_timestamp_ms: Option<u64>,
}

/// Per-link Noise authentication proof tracker, reconnect revalidation cooldowns,
/// and link rebind/retirement containment cooldowns.
#[derive(Debug, Clone)]
pub struct LinkAuthState {
    minimum_retry_interval_ms: u64,
    authenticated_owners: HashMap<String, LinkOwner>,
    last_attempts: HashMap<String, RevalidationAttempt>,
    last_rebind_at: HashMap<String, u64>,
    last_redundant_retirement_at: HashMap<String, u64>,
}

impl Default for LinkAuthState {
    fn default() -> Self {
        Self::new(DEFAULT_LINK_REVALIDATION_RETRY_MS)
    }
}

impl LinkAuthState {
    pub fn new(minimum_retry_interval_ms: u64) -> Self {
        Self {
            minimum_retry_interval_ms,
            authenticated_owners: HashMap::new(),
            last_attempts: HashMap::new(),
            last_rebind_at: HashMap::new(),
            last_redundant_retirement_at: HashMap::new(),
        }
    }

    /// Record that `peer_id`'s current Noise session completed on `link_id`.
    pub fn mark_authenticated(&mut self, link_id: String, relay_address: String, peer_id: String) {
        self.authenticated_owners.insert(
            link_id.clone(),
            LinkOwner {
                peer_id,
                relay_address,
            },
        );
        self.last_attempts.remove(&link_id);
    }

    pub fn is_authenticated(&self, link_id: &str, peer_id: &str) -> bool {
        self.authenticated_owners
            .get(link_id)
            .is_some_and(|owner| owner.peer_id == peer_id)
    }

    /// Return all currently authenticated links owned by `peer_id`.
    /// Callers may check transport liveness against these candidates outside any lock.
    pub fn authenticated_links_for_peer(&self, peer_id: &str) -> Vec<LinkOwnerRef> {
        self.authenticated_owners
            .iter()
            .filter(|(_, owner)| owner.peer_id == peer_id)
            .map(|(link_id, owner)| LinkOwnerRef {
                link_id: link_id.clone(),
                relay_address: owner.relay_address.clone(),
            })
            .collect()
    }

    /// Forget a link's proof and revalidation attempt (e.g. after disconnect).
    pub fn retire_link(&mut self, link_id: &str) {
        self.authenticated_owners.remove(link_id);
        self.last_attempts.remove(link_id);
    }

    /// Forget link proofs belonging to `peer_id`'s previous session generation without
    /// clearing active per-link revalidation cooldowns.
    pub fn retire_peer_proofs(&mut self, peer_id: &str) {
        self.authenticated_owners
            .retain(|_, owner| owner.peer_id != peer_id);
    }

    /// Forget every proof and revalidation attempt owned by a departed peer.
    /// Returns the retired link IDs.
    pub fn retire_links_owned_by(&mut self, peer_id: &str) -> Vec<String> {
        let retired: Vec<String> = self
            .authenticated_owners
            .iter()
            .filter(|(_, owner)| owner.peer_id == peer_id)
            .map(|(link_id, _)| link_id.clone())
            .collect();
        self.authenticated_owners
            .retain(|_, owner| owner.peer_id != peer_id);
        self.last_attempts
            .retain(|_, attempt| attempt.peer_id != peer_id);
        retired
    }

    /// Clear all link proofs and revalidation attempts while preserving containment cooldowns
    /// (matching iOS `BLELinkAuthState.removeAll()`).
    pub fn remove_all(&mut self) {
        self.authenticated_owners.clear();
        self.last_attempts.clear();
    }

    /// Clear all state including rebind/retirement containment cooldowns.
    pub fn clear_all_including_cooldowns(&mut self) {
        self.remove_all();
        self.last_rebind_at.clear();
        self.last_redundant_retirement_at.clear();
    }

    /// Reserve a revalidation attempt for `peer_id` on `link_id`.
    ///
    /// If the caller already verified that another live link `covering_link_id` is still
    /// connected and bound to `peer_id`, pass `Some(covering_link_id)` so revalidation is
    /// suppressed if that covering proof is still owned by `peer_id`.
    pub fn reserve_revalidation(
        &mut self,
        link_id: &str,
        peer_id: &str,
        has_established_session: bool,
        covering_link_id: Option<&str>,
        now_ms: u64,
    ) -> Option<RevalidationReservation> {
        if !has_established_session {
            return None;
        }
        if self.is_authenticated(link_id, peer_id) {
            return None;
        }
        if let Some(cov) = covering_link_id {
            if self.is_authenticated(cov, peer_id) {
                return None;
            }
        }
        let previous = self.last_attempts.get(link_id).cloned();
        if let Some(ref prev) = previous {
            if now_ms < prev.timestamp_ms
                || (now_ms - prev.timestamp_ms) < self.minimum_retry_interval_ms
            {
                return None;
            }
        }
        self.last_attempts.insert(
            link_id.to_owned(),
            RevalidationAttempt {
                peer_id: peer_id.to_owned(),
                timestamp_ms: now_ms,
            },
        );
        Some(RevalidationReservation {
            link_id: link_id.to_owned(),
            peer_id: peer_id.to_owned(),
            timestamp_ms: now_ms,
            previous_peer_id: previous.as_ref().map(|p| p.peer_id.clone()),
            previous_timestamp_ms: previous.map(|p| p.timestamp_ms),
        })
    }

    /// Release an unused reservation, restoring any earlier attempt timestamp if untouched.
    pub fn release_revalidation(&mut self, reservation: &RevalidationReservation) {
        let Some(current) = self.last_attempts.get(&reservation.link_id) else {
            return;
        };
        if current.peer_id != reservation.peer_id || current.timestamp_ms != reservation.timestamp_ms
        {
            return;
        }
        match (
            &reservation.previous_peer_id,
            reservation.previous_timestamp_ms,
        ) {
            (Some(prev_peer), Some(prev_ts)) => {
                self.last_attempts.insert(
                    reservation.link_id.clone(),
                    RevalidationAttempt {
                        peer_id: prev_peer.clone(),
                        timestamp_ms: prev_ts,
                    },
                );
            }
            _ => {
                self.last_attempts.remove(&reservation.link_id);
            }
        }
    }

    /// At most one rotation rebind per link UUID per cooldown window (iOS containment policy).
    pub fn permit_rebind(&mut self, link_uuid: &str, now_ms: u64, cooldown_ms: u64) -> bool {
        self.last_rebind_at
            .retain(|_, &mut ts| now_ms < ts || (now_ms - ts) < cooldown_ms);
        if self.last_rebind_at.contains_key(link_uuid) {
            return false;
        }
        self.last_rebind_at.insert(link_uuid.to_owned(), now_ms);
        true
    }

    /// At most one redundant-link retirement per peer per cooldown window (iOS containment policy).
    pub fn permit_redundant_retirement(
        &mut self,
        peer_id: &str,
        now_ms: u64,
        cooldown_ms: u64,
    ) -> bool {
        self.last_redundant_retirement_at
            .retain(|_, &mut ts| now_ms < ts || (now_ms - ts) < cooldown_ms);
        if self.last_redundant_retirement_at.contains_key(peer_id) {
            return false;
        }
        self.last_redundant_retirement_at
            .insert(peer_id.to_owned(), now_ms);
        true
    }
}

// ---------------------------------------------------------------------------
// Dual-Window Noise Rate Limiter
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseRateLimitConfig {
    pub handshake_window_ms: u64,
    pub max_global_handshakes: usize,
    pub max_peer_handshakes: usize,
    pub message_window_ms: u64,
    pub max_global_messages: usize,
    pub max_peer_messages: usize,
}

impl Default for NoiseRateLimitConfig {
    fn default() -> Self {
        Self {
            handshake_window_ms: DEFAULT_HANDSHAKE_RATE_WINDOW_MS,
            max_global_handshakes: DEFAULT_MAX_GLOBAL_HANDSHAKES_PER_WINDOW,
            max_peer_handshakes: DEFAULT_MAX_PEER_HANDSHAKES_PER_WINDOW,
            message_window_ms: DEFAULT_MESSAGE_RATE_WINDOW_MS,
            max_global_messages: DEFAULT_MAX_GLOBAL_MESSAGES_PER_WINDOW,
            max_peer_messages: DEFAULT_MAX_PEER_MESSAGES_PER_WINDOW,
        }
    }
}

#[derive(Debug, Default, Clone)]
struct SlidingWindowLimiter {
    entries: VecDeque<(u64, Option<String>)>,
    counts_by_peer: HashMap<String, usize>,
}

impl SlidingWindowLimiter {
    fn trim(&mut self, now_ms: u64, window_ms: u64) {
        while let Some(&(at_ms, _)) = self.entries.front() {
            if now_ms >= at_ms && (now_ms - at_ms) >= window_ms {
                if let Some((_, Some(peer))) = self.entries.pop_front() {
                    if let Some(count) = self.counts_by_peer.get_mut(&peer) {
                        if *count <= 1 {
                            self.counts_by_peer.remove(&peer);
                        } else {
                            *count -= 1;
                        }
                    }
                }
            } else {
                break;
            }
        }
    }

    fn allow(
        &mut self,
        peer_id: &str,
        now_ms: u64,
        window_ms: u64,
        global_limit: usize,
        per_peer_limit: usize,
    ) -> bool {
        self.trim(now_ms, window_ms);
        if self.entries.len() >= global_limit {
            return false;
        }
        let peer_count = self.counts_by_peer.get(peer_id).copied().unwrap_or(0);
        if peer_count >= per_peer_limit {
            return false;
        }
        self.entries.push_back((now_ms, Some(peer_id.to_owned())));
        self.counts_by_peer
            .insert(peer_id.to_owned(), peer_count + 1);
        true
    }

    fn reset_peer(&mut self, peer_id: &str) {
        if self.counts_by_peer.remove(peer_id).is_none() {
            return;
        }
        for (_, entry_peer) in &mut self.entries {
            if entry_peer.as_deref() == Some(peer_id) {
                *entry_peer = None;
            }
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.counts_by_peer.clear();
    }
}

/// Dual sliding-window rate limiter enforcing both global and per-peer bounds
/// for Noise handshakes and Noise encrypted messages (matches iOS `NoiseRateLimiter`).
#[derive(Debug, Default, Clone)]
pub struct NoiseRateLimiter {
    config: NoiseRateLimitConfig,
    handshakes: SlidingWindowLimiter,
    messages: SlidingWindowLimiter,
}

impl NoiseRateLimiter {
    pub fn new(config: NoiseRateLimitConfig) -> Self {
        Self {
            config,
            handshakes: SlidingWindowLimiter::default(),
            messages: SlidingWindowLimiter::default(),
        }
    }

    pub fn allow_handshake(&mut self, peer_id: &str, now_ms: u64) -> bool {
        self.messages.trim(now_ms, self.config.message_window_ms);
        self.handshakes.allow(
            peer_id,
            now_ms,
            self.config.handshake_window_ms,
            self.config.max_global_handshakes,
            self.config.max_peer_handshakes,
        )
    }

    pub fn allow_message(&mut self, peer_id: &str, now_ms: u64) -> bool {
        self.handshakes
            .trim(now_ms, self.config.handshake_window_ms);
        self.messages.allow(
            peer_id,
            now_ms,
            self.config.message_window_ms,
            self.config.max_global_messages,
            self.config.max_peer_messages,
        )
    }

    pub fn reset_peer(&mut self, peer_id: &str) {
        self.handshakes.reset_peer(peer_id);
        self.messages.reset_peer(peer_id);
    }

    pub fn reset_all(&mut self) {
        self.handshakes.clear();
        self.messages.clear();
    }

    pub fn tracked_handshake_peer_count(&self) -> usize {
        self.handshakes.counts_by_peer.len()
    }

    pub fn tracked_message_peer_count(&self) -> usize {
        self.messages.counts_by_peer.len()
    }
}

// ---------------------------------------------------------------------------
// Packet Security & Announcement Identity Preflight Policies
// ---------------------------------------------------------------------------

/// Packet types that MUST carry a verified Ed25519 signature (`SecurityManager.SIGNED_MESSAGE_TYPES`).
pub fn packet_requires_signature(packet_type: u8) -> bool {
    matches!(
        MessageType::from_u8(packet_type),
        Some(
            MessageType::Announce
                | MessageType::Message
                | MessageType::Leave
                | MessageType::FileTransfer
                | MessageType::VoiceFrame
        )
    )
}

/// Validates packet timestamp bounds enforced by `SecurityManager`:
/// - Rejects any packet more than `PACKET_FUTURE_SKEW_MS` (10 min) in the future.
/// - For `LEAVE`, also rejects timestamps more than `LEAVE_CLOCK_SKEW_MS` (5 min) from `now_ms`.
pub fn validate_packet_timestamp(packet_type: u8, packet_timestamp_ms: u64, now_ms: u64) -> bool {
    if packet_timestamp_ms > now_ms && (packet_timestamp_ms - now_ms) > PACKET_FUTURE_SKEW_MS {
        return false;
    }
    if packet_type == MessageType::Leave as u8
        && packet_timestamp_ms.abs_diff(now_ms) > LEAVE_CLOCK_SKEW_MS
    {
        return false;
    }
    true
}

/// Validates timestamp bounds for an `ANNOUNCE` packet (`AnnouncementIdentityValidator`).
pub fn validate_announcement_timestamp(
    packet_timestamp_ms: u64,
    now_ms: u64,
    allow_historical: bool,
) -> bool {
    if packet_timestamp_ms > (i64::MAX as u64) {
        return false;
    }
    if packet_timestamp_ms > now_ms && (packet_timestamp_ms - now_ms) > PACKET_FUTURE_SKEW_MS {
        return false;
    }
    let max_past_age = if allow_historical {
        HISTORICAL_ANNOUNCE_MAX_AGE_MS
    } else {
        PACKET_FUTURE_SKEW_MS
    };
    !(now_ms > packet_timestamp_ms && (now_ms - packet_timestamp_ms) > max_past_age)
}

/// Whether a previously-seen duplicate packet is still admissible as a fresh direct neighbor ANNOUNCE.
pub fn is_fresh_direct_announce_duplicate_allowed(packet_type: u8, ttl: u8, max_ttl: u8) -> bool {
    packet_type == MessageType::Announce as u8 && ttl >= max_ttl
}

/// Whether a locally originated Noise packet should be dropped on a local transport bridge
/// (matches `NoiseBridgePolicy.shouldDropBridgedLocalNoisePacket`).
pub fn should_drop_bridged_local_noise_packet(
    packet_type: u8,
    sender_id: &[u8],
    recipient_id: Option<&[u8]>,
    local_peer_id: &[u8],
    is_direct_recipient: bool,
) -> bool {
    let is_noise = packet_type == MessageType::NoiseHandshake as u8
        || packet_type == MessageType::NoiseEncrypted as u8;
    if !is_noise {
        return false;
    }
    if sender_id != local_peer_id {
        return false;
    }
    let Some(recipient) = recipient_id else {
        return false;
    };
    if recipient == BROADCAST_RECIPIENT_ID {
        return false;
    }
    is_direct_recipient
}

/// Result of side-effect-free announcement preflight before Ed25519 signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnouncementPreflight {
    pub announcement: AnnouncementPacket,
    pub canonical_signing_bytes: Vec<u8>,
}

fn peer_id_matches_hex(peer_id: &[u8; 8], hex_str: &str) -> bool {
    let bytes = hex_str.as_bytes();
    if bytes.len() != 16 {
        return false;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in peer_id.iter().enumerate() {
        let hi = HEX[(b >> 4) as usize];
        let lo = HEX[(b & 0x0f) as usize];
        if bytes[2 * i].to_ascii_lowercase() != hi || bytes[2 * i + 1].to_ascii_lowercase() != lo {
            return false;
        }
    }
    true
}

/// Performs all non-cryptographic preflight checks for a self-signed mesh `ANNOUNCE`:
/// type, timestamp window, TLV decode, 32-byte key sizes, Noise-key-to-peerID binding for both
/// `packet.sender_id` and `claimed_peer_id`, presence of signature, and canonical signing preimage.
///
/// Callers then verify `packet.signature` over `canonical_signing_bytes` using
/// `announcement.signing_public_key` (via `crypto_ed25519_verify` or an injected test verifier).
pub fn preflight_announcement_identity(
    packet: &BitchatPacket,
    claimed_peer_id: &str,
    now_ms: u64,
    allow_historical: bool,
) -> Option<AnnouncementPreflight> {
    if packet.packet_type != MessageType::Announce as u8 {
        return None;
    }
    if !validate_announcement_timestamp(packet.timestamp, now_ms, allow_historical) {
        return None;
    }
    let announcement = AnnouncementPacket::decode(&packet.payload).ok()?;
    if announcement.noise_public_key.len() != 32 || announcement.signing_public_key.len() != 32 {
        return None;
    }
    let derived = short_peer_id_bytes(&announcement.noise_public_key);
    if packet.sender_id.as_slice() != derived.as_slice() {
        return None;
    }
    if !peer_id_matches_hex(&derived, claimed_peer_id) {
        return None;
    }
    packet.signature.as_ref()?;
    let canonical_signing_bytes = packet.encode_for_signing().ok()?;
    Some(AnnouncementPreflight {
        announcement,
        canonical_signing_bytes,
    })
}

// ---------------------------------------------------------------------------
// Private Media HSTS Pin & Send Admission Policy
// ---------------------------------------------------------------------------

/// Status of the per-generation authenticated peer-state proof (Noise payload `0x21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerStateProofStatus {
    Missing,
    Awaiting,
    TimedOut,
    Proven { supports_private_media: bool },
}

/// Policy outcome for sending a private media file to a peer (`PrivateMediaSecurity.kt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateMediaSendDecision {
    NeedsHandshake,
    AwaitingPeerState,
    Encrypted,
    RequiresLegacyConsent,
    BlockedPinnedUnsupported,
    BlockedPinnedTimedOut,
}

/// Evaluates HSTS-style private media send policy:
/// - Without a live authenticated Noise session, always demands a handshake.
/// - While waiting (or before coordinator installation), always waits.
/// - Once `is_private_media_pinned` is true, downgrade to legacy unencrypted wire is NEVER allowed.
pub fn evaluate_private_media_send_policy(
    has_valid_authenticated_session: bool,
    peer_state_status: PeerStateProofStatus,
    is_private_media_pinned: bool,
) -> PrivateMediaSendDecision {
    if !has_valid_authenticated_session {
        return PrivateMediaSendDecision::NeedsHandshake;
    }
    match peer_state_status {
        PeerStateProofStatus::Missing | PeerStateProofStatus::Awaiting => {
            PrivateMediaSendDecision::AwaitingPeerState
        }
        PeerStateProofStatus::Proven {
            supports_private_media: true,
        } => PrivateMediaSendDecision::Encrypted,
        PeerStateProofStatus::Proven {
            supports_private_media: false,
        } => {
            if is_private_media_pinned {
                PrivateMediaSendDecision::BlockedPinnedUnsupported
            } else {
                PrivateMediaSendDecision::RequiresLegacyConsent
            }
        }
        PeerStateProofStatus::TimedOut => {
            if is_private_media_pinned {
                PrivateMediaSendDecision::BlockedPinnedTimedOut
            } else {
                PrivateMediaSendDecision::RequiresLegacyConsent
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_auth_state_revalidation_release_and_containment_cooldowns() {
        let mut state = LinkAuthState::new(60_000);
        // Fresh direct link revalidates once, then respects cooldown
        let res = state
            .reserve_revalidation("link-1", "peer-a", true, None, 100)
            .unwrap();
        assert!(state
            .reserve_revalidation("link-1", "peer-a", true, None, 101)
            .is_none());

        // Release restores eligibility immediately
        state.release_revalidation(&res);
        assert!(state
            .reserve_revalidation("link-1", "peer-a", true, None, 102)
            .is_some());
        assert!(state
            .reserve_revalidation("link-1", "peer-a", true, None, 60_101)
            .is_none());
        assert!(state
            .reserve_revalidation("link-1", "peer-a", true, None, 60_102)
            .is_some());

        // Authenticated link suppresses revalidation on itself and on another link when passed as covering
        state.mark_authenticated("link-old".into(), "addr-old".into(), "peer-a".into());
        assert!(state
            .reserve_revalidation("link-old", "peer-a", true, None, 100_000)
            .is_none());
        assert!(state
            .reserve_revalidation("link-new", "peer-a", true, Some("link-old"), 100_000)
            .is_none());

        // retire_peer_proofs invalidates proofs without clearing active cooldowns
        assert!(state
            .reserve_revalidation("link-new", "peer-a", true, None, 100_000)
            .is_some());
        state.retire_peer_proofs("peer-a");
        assert!(state.authenticated_links_for_peer("peer-a").is_empty());
        assert!(state
            .reserve_revalidation("link-new", "peer-a", true, None, 100_001)
            .is_none());

        // Containment cooldowns survive remove_all()
        assert!(state.permit_rebind("uuid-1", 1_000, 30_000));
        assert!(!state.permit_rebind("uuid-1", 2_000, 30_000));
        state.remove_all();
        assert!(!state.permit_rebind("uuid-1", 2_500, 30_000));
        assert!(state.permit_rebind("uuid-1", 31_000, 30_000));
    }

    #[test]
    fn noise_rate_limiter_enforces_global_per_peer_and_window_expiry() {
        let mut limiter = NoiseRateLimiter::new(NoiseRateLimitConfig {
            handshake_window_ms: 60_000,
            max_global_handshakes: 3,
            max_peer_handshakes: 2,
            message_window_ms: 1_000,
            max_global_messages: 4,
            max_peer_messages: 2,
        });
        assert!(limiter.allow_handshake("p1", 1_000));
        assert!(limiter.allow_handshake("p1", 2_000));
        assert!(!limiter.allow_handshake("p1", 3_000)); // per-peer limit
        assert!(limiter.allow_handshake("p2", 4_000));
        assert!(!limiter.allow_handshake("p3", 5_000)); // global limit
        // After window expiry, p1 is allowed again
        assert!(limiter.allow_handshake("p1", 61_000));
        limiter.reset_peer("p1");
        assert_eq!(limiter.tracked_handshake_peer_count(), 1);
    }

    #[test]
    fn packet_timestamp_and_private_media_hsts_policies() {
        let now = 1_700_000_000_000u64;
        assert!(validate_packet_timestamp(MessageType::Message as u8, now, now));
        assert!(validate_packet_timestamp(
            MessageType::Message as u8,
            now - 3_600_000,
            now
        ));
        assert!(!validate_packet_timestamp(
            MessageType::Message as u8,
            now + PACKET_FUTURE_SKEW_MS + 1,
            now
        ));
        assert!(!validate_packet_timestamp(
            MessageType::Leave as u8,
            now - LEAVE_CLOCK_SKEW_MS - 1,
            now
        ));
        assert!(validate_packet_timestamp(
            MessageType::Leave as u8,
            now - LEAVE_CLOCK_SKEW_MS,
            now
        ));

        assert_eq!(
            evaluate_private_media_send_policy(false, PeerStateProofStatus::Proven { supports_private_media: true }, true),
            PrivateMediaSendDecision::NeedsHandshake
        );
        assert_eq!(
            evaluate_private_media_send_policy(true, PeerStateProofStatus::Proven { supports_private_media: false }, true),
            PrivateMediaSendDecision::BlockedPinnedUnsupported
        );
        assert_eq!(
            evaluate_private_media_send_policy(true, PeerStateProofStatus::TimedOut, true),
            PrivateMediaSendDecision::BlockedPinnedTimedOut
        );
        assert_eq!(
            evaluate_private_media_send_policy(true, PeerStateProofStatus::TimedOut, false),
            PrivateMediaSendDecision::RequiresLegacyConsent
        );
    }
}
