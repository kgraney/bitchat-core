//! Direct-link Noise authentication state, dual-window Noise rate limiting,
//! packet security / announcement identity preflight, and HSTS-style private
//! media send admission policies.
//!
//! Shared across Android (`NoiseLinkAuthState.kt`, `AnnouncementIdentityValidator.kt`,
//! `SecurityManager.kt`, `PrivateMediaSecurity.kt`, `NoiseBridgePolicy.kt`) and iOS
//! (`BLELinkAuthState.swift`, `NoiseRateLimiter.swift`).

use std::collections::{HashMap, VecDeque};

use bitchat_wire::{
    private_media_stable_id, public_key_fingerprint_hex, short_peer_id_bytes, AnnouncementPacket,
    AuthenticatedPeerStatePacket, BitchatPacket, MessageType, PeerCapabilities,
    BROADCAST_RECIPIENT_ID,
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
/// Default max global Noise handshakes per minute (Android default).
pub const DEFAULT_MAX_GLOBAL_HANDSHAKES_PER_WINDOW: usize = 100;
/// iOS canonical max global Noise handshakes per minute (`NoiseSecurityConstants.swift`).
pub const IOS_MAX_GLOBAL_HANDSHAKES_PER_WINDOW: usize = 30;
/// Default max per-peer Noise handshakes per minute.
pub const DEFAULT_MAX_PEER_HANDSHAKES_PER_WINDOW: usize = 10;
/// Default sliding-window duration for Noise encrypted-message rate limiting (1 s).
pub const DEFAULT_MESSAGE_RATE_WINDOW_MS: u64 = 1_000;
/// Default max global Noise messages per second (Android default).
pub const DEFAULT_MAX_GLOBAL_MESSAGES_PER_WINDOW: usize = 1_000;
/// iOS canonical max global Noise messages per second (`NoiseSecurityConstants.swift`).
pub const IOS_MAX_GLOBAL_MESSAGES_PER_WINDOW: usize = 500;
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
            if is_cooling_down(prev.timestamp_ms, now_ms, self.minimum_retry_interval_ms) {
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
        if current.peer_id != reservation.peer_id
            || current.timestamp_ms != reservation.timestamp_ms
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
            .retain(|_, &mut ts| is_cooling_down(ts, now_ms, cooldown_ms));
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
            .retain(|_, &mut ts| is_cooling_down(ts, now_ms, cooldown_ms));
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

impl NoiseRateLimitConfig {
    /// Canonical iOS rate-limiter defaults (`30` global handshakes/min, `500` global msgs/sec).
    pub const fn ios_defaults() -> Self {
        Self {
            handshake_window_ms: DEFAULT_HANDSHAKE_RATE_WINDOW_MS,
            max_global_handshakes: IOS_MAX_GLOBAL_HANDSHAKES_PER_WINDOW,
            max_peer_handshakes: DEFAULT_MAX_PEER_HANDSHAKES_PER_WINDOW,
            message_window_ms: DEFAULT_MESSAGE_RATE_WINDOW_MS,
            max_global_messages: IOS_MAX_GLOBAL_MESSAGES_PER_WINDOW,
            max_peer_messages: DEFAULT_MAX_PEER_MESSAGES_PER_WINDOW,
        }
    }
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

/// Whether `at_ms` is less than `cooldown_ms` away. A stamp further ahead than that was made
/// before the clock was set back, and must not block until the clock catches up.
pub(crate) const fn is_cooling_down(at_ms: u64, now_ms: u64, cooldown_ms: u64) -> bool {
    now_ms.abs_diff(at_ms) < cooldown_ms
}

#[derive(Debug, Default, Clone)]
struct SlidingWindowLimiter {
    entries: VecDeque<(u64, Option<String>)>,
    counts_by_peer: HashMap<String, usize>,
}

impl SlidingWindowLimiter {
    fn trim(&mut self, now_ms: u64, window_ms: u64) {
        // The clock was set back: count those entries as recent instead of keeping them, and
        // everything behind them, until it catches up.
        for (at_ms, _) in self.entries.iter_mut().rev() {
            if *at_ms <= now_ms {
                break;
            }
            *at_ms = now_ms;
        }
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
    /// All acceptable Ed25519 signing preimages (canonical legacy-padded preimage first,
    /// followed by the wire-padded compatibility preimage when block sizes differ).
    pub signing_preimages: Vec<Vec<u8>>,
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
    let signing_preimages = packet.signing_preimages_for_verification().ok()?;
    let canonical_signing_bytes = signing_preimages.first()?.clone();
    Some(AnnouncementPreflight {
        announcement,
        canonical_signing_bytes,
        signing_preimages,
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

// ---------------------------------------------------------------------------
// Authenticated Peer-State (0x21) Generation Coordinator
// ---------------------------------------------------------------------------

/// Default proof watchdog timeout for authenticated peer-state exchange (5 s).
pub const DEFAULT_PEER_STATE_PROOF_TIMEOUT_MS: u64 = 5_000;

/// Validated peer-state proof status for a tracked Noise session generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerStateCoordinatorStatus {
    Missing,
    Awaiting,
    TimedOut,
    Proven(AuthenticatedPeerStatePacket),
}

impl PeerStateCoordinatorStatus {
    /// Converts this coordinator status into the compact [`PeerStateProofStatus`] consumed by
    /// [`evaluate_private_media_send_policy`].
    pub fn to_proof_status(&self) -> PeerStateProofStatus {
        match self {
            Self::Missing => PeerStateProofStatus::Missing,
            Self::Awaiting => PeerStateProofStatus::Awaiting,
            Self::TimedOut => PeerStateProofStatus::TimedOut,
            Self::Proven(state) => PeerStateProofStatus::Proven {
                supports_private_media: state
                    .capabilities
                    .contains(PeerCapabilities::PRIVATE_MEDIA),
            },
        }
    }
}

/// Outcome of installing or looking up a peer-state watchdog entry for a live Noise generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerStateInstallOutcome {
    Invalid,
    AlreadyTracked {
        generation_seq: u64,
        fingerprint: String,
        status: PeerStateCoordinatorStatus,
    },
    Installed {
        generation_seq: u64,
        fingerprint: String,
    },
}

/// Side-effect-free preflight result for an incoming Noise payload `0x21` peer-state packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerStateReceivePreflight {
    Reject,
    AlreadyProvenIdempotent,
    NeedsPersist {
        generation_seq: u64,
        fingerprint: String,
    },
}

/// Result of committing a durably persisted peer-state proof into the coordinator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerStateCommitOutcome {
    Rejected,
    Committed { should_echo: bool },
}

#[derive(Debug, Clone)]
struct PeerStateSessionEntry {
    remote_static: [u8; 32],
    session_token: [u8; 32],
    fingerprint: String,
    generation_seq: u64,
    status: PeerStateCoordinatorStatus,
    echo_sent: bool,
}

/// Validates that `(peer_id, remote_static, session_token)` represents a bound Noise session:
/// - `remote_static` is 32 bytes and its derived short peer ID matches `peer_id` (case-insensitive).
/// - `session_token` is 32 bytes and not all zeros.
///
/// Returns the lowercase 64-hex SHA-256 fingerprint of `remote_static` when valid.
pub fn validate_authenticated_peer_session(
    peer_id: &str,
    remote_static: &[u8],
    session_token: &[u8],
) -> Option<String> {
    if remote_static.len() != 32 || session_token.len() != 32 {
        return None;
    }
    if session_token.iter().all(|&b| b == 0) {
        return None;
    }
    let derived = short_peer_id_bytes(remote_static);
    if !peer_id_matches_hex(&derived, peer_id) {
        return None;
    }
    Some(public_key_fingerprint_hex(remote_static))
}

/// Peer IDs are validated case-insensitively, so sessions are keyed by the lowercase form.
fn session_key(peer_id: &str) -> String {
    peer_id.to_ascii_lowercase()
}

/// Sans-I/O generation-scoped state machine for Noise payload `0x21` authenticated peer-state
/// exchange (`AuthenticatedPeerStateCoordinator.kt`).
///
/// Native callers wrap [`Self::install_or_get_session`], [`Self::preflight_receive`], durable
/// persistence (`store.persist`), and [`Self::commit_received`] under their Noise session lease
/// so a generation replacement can never interleave with durable persistence or memory publication.
#[derive(Debug, Default, Clone)]
pub struct PeerStateCoordinatorState {
    next_generation_seq: u64,
    sessions: HashMap<String, PeerStateSessionEntry>,
}

impl PeerStateCoordinatorState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Install a fresh `Awaiting` entry for this exact `(remote_static, session_token)` generation,
    /// or return `AlreadyTracked` without resetting the watchdog if already installed.
    pub fn install_or_get_session(
        &mut self,
        peer_id: &str,
        remote_static: &[u8],
        session_token: &[u8],
    ) -> PeerStateInstallOutcome {
        let Some(fingerprint) =
            validate_authenticated_peer_session(peer_id, remote_static, session_token)
        else {
            return PeerStateInstallOutcome::Invalid;
        };
        let remote_arr: [u8; 32] = remote_static.try_into().unwrap();
        let token_arr: [u8; 32] = session_token.try_into().unwrap();

        if let Some(existing) = self.sessions.get(&session_key(peer_id)) {
            if existing.remote_static == remote_arr && existing.session_token == token_arr {
                return PeerStateInstallOutcome::AlreadyTracked {
                    generation_seq: existing.generation_seq,
                    fingerprint: existing.fingerprint.clone(),
                    status: existing.status.clone(),
                };
            }
        }

        self.next_generation_seq = self.next_generation_seq.wrapping_add(1).max(1);
        let generation_seq = self.next_generation_seq;
        self.sessions.insert(
            session_key(peer_id),
            PeerStateSessionEntry {
                remote_static: remote_arr,
                session_token: token_arr,
                fingerprint: fingerprint.clone(),
                generation_seq,
                status: PeerStateCoordinatorStatus::Awaiting,
                echo_sent: false,
            },
        );
        PeerStateInstallOutcome::Installed {
            generation_seq,
            fingerprint,
        }
    }

    /// Transition an `Awaiting` generation to `TimedOut` when its watchdog expires.
    /// Returns `true` only if this exact `generation_seq` was still active and `Awaiting`.
    pub fn mark_timed_out(&mut self, peer_id: &str, generation_seq: u64) -> bool {
        let Some(current) = self.sessions.get_mut(&session_key(peer_id)) else {
            return false;
        };
        if current.generation_seq != generation_seq
            || !matches!(current.status, PeerStateCoordinatorStatus::Awaiting)
        {
            return false;
        }
        current.status = PeerStateCoordinatorStatus::TimedOut;
        true
    }

    /// Returns `true` if `peer_id`'s active generation is `generation_seq` and still `Awaiting`.
    pub fn is_generation_awaiting(&self, peer_id: &str, generation_seq: u64) -> bool {
        self.sessions
            .get(&session_key(peer_id))
            .is_some_and(|entry| {
                entry.generation_seq == generation_seq
                    && matches!(entry.status, PeerStateCoordinatorStatus::Awaiting)
            })
    }

    /// Side-effect-free preflight before durably persisting an incoming `0x21` peer-state proof.
    ///
    /// - Rejects invalid/unbound sessions, unknown peers, or stale session generations.
    /// - Returns `AlreadyProvenIdempotent` for an exact replay of the already-proven state.
    /// - Rejects conflicting proofs within the same generation.
    /// - Returns `NeedsPersist` when the caller should durably persist and then call
    ///   [`Self::commit_received`].
    pub fn preflight_receive(
        &self,
        peer_id: &str,
        remote_static: &[u8],
        session_token: &[u8],
        state: &AuthenticatedPeerStatePacket,
    ) -> PeerStateReceivePreflight {
        let Some(fingerprint) =
            validate_authenticated_peer_session(peer_id, remote_static, session_token)
        else {
            return PeerStateReceivePreflight::Reject;
        };
        let Some(current) = self.sessions.get(&session_key(peer_id)) else {
            return PeerStateReceivePreflight::Reject;
        };
        if current.fingerprint != fingerprint
            || current.remote_static.as_slice() != remote_static
            || current.session_token.as_slice() != session_token
        {
            return PeerStateReceivePreflight::Reject;
        }
        if let PeerStateCoordinatorStatus::Proven(ref existing_state) = current.status {
            return if existing_state == state {
                PeerStateReceivePreflight::AlreadyProvenIdempotent
            } else {
                PeerStateReceivePreflight::Reject
            };
        }
        PeerStateReceivePreflight::NeedsPersist {
            generation_seq: current.generation_seq,
            fingerprint: current.fingerprint.clone(),
        }
    }

    /// Commit a proof after durable persistence succeeded under the Noise session lease.
    pub fn commit_received(
        &mut self,
        peer_id: &str,
        generation_seq: u64,
        state: AuthenticatedPeerStatePacket,
    ) -> PeerStateCommitOutcome {
        let Some(current) = self.sessions.get_mut(&session_key(peer_id)) else {
            return PeerStateCommitOutcome::Rejected;
        };
        if current.generation_seq != generation_seq {
            return PeerStateCommitOutcome::Rejected;
        }
        if let PeerStateCoordinatorStatus::Proven(ref existing_state) = current.status {
            return if existing_state == &state {
                PeerStateCommitOutcome::Committed { should_echo: false }
            } else {
                PeerStateCommitOutcome::Rejected
            };
        }
        current.status = PeerStateCoordinatorStatus::Proven(state);
        let should_echo = !current.echo_sent;
        current.echo_sent = true;
        PeerStateCommitOutcome::Committed { should_echo }
    }

    /// Look up the proof status for an exact `(remote_static, session_token)` generation.
    pub fn status(
        &self,
        peer_id: &str,
        remote_static: &[u8],
        session_token: &[u8],
    ) -> PeerStateCoordinatorStatus {
        let Some(fingerprint) =
            validate_authenticated_peer_session(peer_id, remote_static, session_token)
        else {
            return PeerStateCoordinatorStatus::Missing;
        };
        self.sessions
            .get(&session_key(peer_id))
            .filter(|entry| {
                entry.fingerprint == fingerprint
                    && entry.remote_static.as_slice() == remote_static
                    && entry.session_token.as_slice() == session_token
            })
            .map(|entry| entry.status.clone())
            .unwrap_or(PeerStateCoordinatorStatus::Missing)
    }

    /// Remove tracking state for `peer_id`. Returns `true` if an entry existed.
    pub fn clear(&mut self, peer_id: &str) -> bool {
        self.sessions.remove(&session_key(peer_id)).is_some()
    }

    /// Remove all tracked peer-state sessions.
    pub fn clear_all(&mut self) {
        self.sessions.clear();
    }
}

// ---------------------------------------------------------------------------
// Private Media Transfer Admission & Wire Framing Helpers
// ---------------------------------------------------------------------------

/// Wire transport mode chosen for a private media transfer (`PrivateMediaTransfer.kt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateMediaWireMode {
    EncryptedNoise0x20,
    SignedDirectedRaw0x22,
}

/// Deterministic admission plan for preparing a private media transfer before encoding/encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateMediaTransferPlan {
    UseWireMode(PrivateMediaWireMode),
    RequiresLegacyConsent,
    NeedsHandshake,
    AwaitingPeerState,
    RejectedPayloadTooLarge,
    RejectedBlockedPinnedUnsupported,
    RejectedBlockedPinnedTimedOut,
}

/// Maximum raw content byte upper bound carried across `max_fragments * max_fragment_size`.
pub fn private_media_payload_upper_bound(max_fragments: u32, max_fragment_size: u32) -> u64 {
    u64::from(max_fragments).saturating_mul(u64::from(max_fragment_size))
}

/// Evaluates fail-fast size limits and HSTS/legacy-consent wire mode selection for private media.
///
/// Size rejection runs BEFORE policy evaluation so oversized payloads are rejected without
/// allocating TLV, encryption, or signing copies.
pub fn plan_private_media_transfer(
    content_len: u64,
    max_fragments: u32,
    max_fragment_size: u32,
    policy: PrivateMediaSendDecision,
    allow_legacy_fallback: bool,
) -> PrivateMediaTransferPlan {
    if content_len > private_media_payload_upper_bound(max_fragments, max_fragment_size) {
        return PrivateMediaTransferPlan::RejectedPayloadTooLarge;
    }
    match policy {
        PrivateMediaSendDecision::Encrypted => {
            PrivateMediaTransferPlan::UseWireMode(PrivateMediaWireMode::EncryptedNoise0x20)
        }
        PrivateMediaSendDecision::RequiresLegacyConsent => {
            if allow_legacy_fallback {
                PrivateMediaTransferPlan::UseWireMode(PrivateMediaWireMode::SignedDirectedRaw0x22)
            } else {
                PrivateMediaTransferPlan::RequiresLegacyConsent
            }
        }
        PrivateMediaSendDecision::NeedsHandshake => PrivateMediaTransferPlan::NeedsHandshake,
        PrivateMediaSendDecision::AwaitingPeerState => PrivateMediaTransferPlan::AwaitingPeerState,
        PrivateMediaSendDecision::BlockedPinnedUnsupported => {
            PrivateMediaTransferPlan::RejectedBlockedPinnedUnsupported
        }
        PrivateMediaSendDecision::BlockedPinnedTimedOut => {
            PrivateMediaTransferPlan::RejectedBlockedPinnedTimedOut
        }
    }
}

/// Wire packet version for a private media outer packet (`1` for small `0x20`, `2` for `> 65535B` or `0x22`).
pub fn private_media_packet_version(mode: PrivateMediaWireMode, payload_len: u64) -> u8 {
    match mode {
        PrivateMediaWireMode::EncryptedNoise0x20 => {
            if payload_len > 0xFFFF {
                2
            } else {
                1
            }
        }
        PrivateMediaWireMode::SignedDirectedRaw0x22 => 2,
    }
}

/// Outer `BitchatPacket` message type byte for the chosen private media wire mode.
pub fn private_media_packet_type(mode: PrivateMediaWireMode) -> u8 {
    match mode {
        PrivateMediaWireMode::EncryptedNoise0x20 => MessageType::NoiseEncrypted as u8,
        PrivateMediaWireMode::SignedDirectedRaw0x22 => MessageType::FileTransfer as u8,
    }
}

/// Stable shared message ID for private media: defined ONLY for Noise-encrypted `0x20` transfers;
/// raw directed `0x22` transfers return `None` so each device uses a local ID.
pub fn private_media_message_id_for_mode(
    mode: PrivateMediaWireMode,
    sender_peer_id: &str,
    recipient_peer_id: &str,
    file_name: &str,
) -> Option<String> {
    match mode {
        PrivateMediaWireMode::EncryptedNoise0x20 => {
            private_media_stable_id(sender_peer_id, recipient_peer_id, file_name)
        }
        PrivateMediaWireMode::SignedDirectedRaw0x22 => None,
    }
}

/// Checks that the final mesh fragment count is non-empty and within `max_fragments`.
pub fn private_media_fragments_within_limit(fragment_count: u32, max_fragments: u32) -> bool {
    fragment_count >= 1 && fragment_count <= max_fragments
}

/// Inbound file transfer delivery plan (matching iOS `BLEFileTransferPolicy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncomingFileDeliveryPlan {
    pub is_private_message: bool,
    pub should_track_for_sync: bool,
}

/// Returns `true` iff an inbound `FILE_TRANSFER` packet from `sender_id` is a self-echo that
/// must be dropped (exempting RSR responses with `ttl == 0` so gossip restore replays work).
pub fn is_file_transfer_self_echo(
    sender_id: &[u8; 8],
    local_peer_id: &[u8; 8],
    is_rsr: bool,
    ttl: u8,
) -> bool {
    sender_id == local_peer_id && !(is_rsr && ttl == 0)
}

/// Evaluates whether an inbound `FILE_TRANSFER` packet should be delivered publicly (tracked for
/// gossip sync), privately (never tracked for sync, never accepted via RSR), or dropped.
pub fn plan_incoming_file_delivery(
    recipient_id: Option<&[u8; 8]>,
    local_peer_id: &[u8; 8],
    is_rsr: bool,
) -> Option<IncomingFileDeliveryPlan> {
    let Some(recipient) = recipient_id else {
        return Some(IncomingFileDeliveryPlan {
            is_private_message: false,
            should_track_for_sync: true,
        });
    };
    if *recipient == BROADCAST_RECIPIENT_ID {
        return Some(IncomingFileDeliveryPlan {
            is_private_message: false,
            should_track_for_sync: true,
        });
    }
    // Gossip sync never archives or serves directed file transfers.
    if is_rsr || recipient != local_peer_id {
        return None;
    }
    Some(IncomingFileDeliveryPlan {
        is_private_message: true,
        should_track_for_sync: false,
    })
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
        assert!(validate_packet_timestamp(
            MessageType::Message as u8,
            now,
            now
        ));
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
            evaluate_private_media_send_policy(
                false,
                PeerStateProofStatus::Proven {
                    supports_private_media: true
                },
                true
            ),
            PrivateMediaSendDecision::NeedsHandshake
        );
        assert_eq!(
            evaluate_private_media_send_policy(
                true,
                PeerStateProofStatus::Proven {
                    supports_private_media: false
                },
                true
            ),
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

    #[test]
    fn peer_state_coordinator_generation_lifecycle_idempotence_and_conflict() {
        let remote_static = [0x42u8; 32];
        let peer_id = bitchat_wire::short_peer_id_hex(&remote_static);
        let token1 = [0x11u8; 32];
        let token2 = [0x22u8; 32];
        let zero_token = [0u8; 32];

        let state_v1 = AuthenticatedPeerStatePacket {
            capabilities: bitchat_wire::PeerCapabilities(1),
            signing_public_key: vec![0xAA; 32],
        };
        let state_v2 = AuthenticatedPeerStatePacket {
            capabilities: bitchat_wire::PeerCapabilities(1),
            signing_public_key: vec![0xBB; 32],
        };

        let mut coord = PeerStateCoordinatorState::new();

        // Reject unbound peer ID and all-zero session token
        assert_eq!(
            coord.install_or_get_session("0000000000000000", &remote_static, &token1),
            PeerStateInstallOutcome::Invalid
        );
        assert_eq!(
            coord.install_or_get_session(&peer_id, &remote_static, &zero_token),
            PeerStateInstallOutcome::Invalid
        );

        // Install gen 1
        let gen1 = match coord.install_or_get_session(&peer_id, &remote_static, &token1) {
            PeerStateInstallOutcome::Installed { generation_seq, .. } => generation_seq,
            other => panic!("expected Installed, got {other:?}"),
        };
        assert!(coord.is_generation_awaiting(&peer_id, gen1));

        // Peer IDs are case-insensitive: another spelling is the same session
        let upper = peer_id.to_uppercase();
        assert!(coord.is_generation_awaiting(&upper, gen1));
        assert!(matches!(
            coord.install_or_get_session(&upper, &remote_static, &token1),
            PeerStateInstallOutcome::AlreadyTracked { generation_seq, .. } if generation_seq == gen1
        ));

        // Re-ensuring same generation does not reset or allocate a new sequence
        assert!(matches!(
            coord.install_or_get_session(&peer_id, &remote_static, &token1),
            PeerStateInstallOutcome::AlreadyTracked { generation_seq, status: PeerStateCoordinatorStatus::Awaiting, .. }
                if generation_seq == gen1
        ));

        // Timeout gen 1, then late proof still accepted and echoes once
        assert!(coord.mark_timed_out(&peer_id, gen1));
        assert!(!coord.mark_timed_out(&peer_id, gen1));
        assert_eq!(
            coord.status(&peer_id, &remote_static, &token1),
            PeerStateCoordinatorStatus::TimedOut
        );

        assert!(matches!(
            coord.preflight_receive(&peer_id, &remote_static, &token1, &state_v1),
            PeerStateReceivePreflight::NeedsPersist { generation_seq, .. } if generation_seq == gen1
        ));
        assert_eq!(
            coord.commit_received(&peer_id, gen1, state_v1.clone()),
            PeerStateCommitOutcome::Committed { should_echo: true }
        );
        assert_eq!(
            coord.status(&peer_id, &remote_static, &token1),
            PeerStateCoordinatorStatus::Proven(state_v1.clone())
        );

        // Equal replay is idempotent; conflicting state in same generation is rejected
        assert_eq!(
            coord.preflight_receive(&peer_id, &remote_static, &token1, &state_v1),
            PeerStateReceivePreflight::AlreadyProvenIdempotent
        );
        assert_eq!(
            coord.preflight_receive(&peer_id, &remote_static, &token1, &state_v2),
            PeerStateReceivePreflight::Reject
        );

        // New generation resets status to Awaiting; stale gen1 commit/timeout/preflight are rejected
        let gen2 = match coord.install_or_get_session(&peer_id, &remote_static, &token2) {
            PeerStateInstallOutcome::Installed { generation_seq, .. } => generation_seq,
            other => panic!("expected Installed for gen2, got {other:?}"),
        };
        assert_ne!(gen1, gen2);
        assert!(!coord.mark_timed_out(&peer_id, gen1));
        assert_eq!(
            coord.preflight_receive(&peer_id, &remote_static, &token1, &state_v1),
            PeerStateReceivePreflight::Reject
        );
        assert_eq!(
            coord.commit_received(&peer_id, gen1, state_v1),
            PeerStateCommitOutcome::Rejected
        );
        assert_eq!(
            coord.status(&peer_id, &remote_static, &token1),
            PeerStateCoordinatorStatus::Missing
        );
        assert_eq!(
            coord.status(&peer_id, &remote_static, &token2),
            PeerStateCoordinatorStatus::Awaiting
        );
    }

    #[test]
    fn private_media_transfer_planning_and_framing_helpers() {
        assert_eq!(private_media_payload_upper_bound(256, 469), 120_064);
        assert_eq!(
            plan_private_media_transfer(
                120_065,
                256,
                469,
                PrivateMediaSendDecision::Encrypted,
                true
            ),
            PrivateMediaTransferPlan::RejectedPayloadTooLarge
        );
        assert_eq!(
            plan_private_media_transfer(
                1024,
                256,
                469,
                PrivateMediaSendDecision::RequiresLegacyConsent,
                false
            ),
            PrivateMediaTransferPlan::RequiresLegacyConsent
        );
        assert_eq!(
            plan_private_media_transfer(
                1024,
                256,
                469,
                PrivateMediaSendDecision::RequiresLegacyConsent,
                true
            ),
            PrivateMediaTransferPlan::UseWireMode(PrivateMediaWireMode::SignedDirectedRaw0x22)
        );
        assert_eq!(
            plan_private_media_transfer(
                1024,
                256,
                469,
                PrivateMediaSendDecision::BlockedPinnedTimedOut,
                true
            ),
            PrivateMediaTransferPlan::RejectedBlockedPinnedTimedOut
        );

        assert_eq!(
            private_media_packet_version(PrivateMediaWireMode::EncryptedNoise0x20, 65_535),
            1
        );
        assert_eq!(
            private_media_packet_version(PrivateMediaWireMode::EncryptedNoise0x20, 65_536),
            2
        );
        assert_eq!(
            private_media_packet_version(PrivateMediaWireMode::SignedDirectedRaw0x22, 100),
            2
        );
        assert_eq!(
            private_media_packet_type(PrivateMediaWireMode::EncryptedNoise0x20),
            MessageType::NoiseEncrypted as u8
        );
        assert_eq!(
            private_media_packet_type(PrivateMediaWireMode::SignedDirectedRaw0x22),
            MessageType::FileTransfer as u8
        );
        let media_name = "img_550e8400-e29b-41d4-a716-446655440000.jpg";
        assert!(private_media_message_id_for_mode(
            PrivateMediaWireMode::EncryptedNoise0x20,
            "0102030405060708",
            "1112131415161718",
            media_name
        )
        .is_some());
        assert_eq!(
            private_media_message_id_for_mode(
                PrivateMediaWireMode::EncryptedNoise0x20,
                "0102030405060708",
                "1112131415161718",
                "photo.jpg"
            ),
            None
        );
        assert_eq!(
            private_media_message_id_for_mode(
                PrivateMediaWireMode::SignedDirectedRaw0x22,
                "0102030405060708",
                "1112131415161718",
                media_name
            ),
            None
        );
        assert!(!private_media_fragments_within_limit(0, 256));
        assert!(private_media_fragments_within_limit(256, 256));
        assert!(!private_media_fragments_within_limit(257, 256));
    }

    #[test]
    fn incoming_file_delivery_policy_enforces_self_echo_and_directed_rsr_rejection() {
        let me = [0x11u8; 8];
        let other = [0x22u8; 8];
        assert!(is_file_transfer_self_echo(&me, &me, false, 3));
        assert!(is_file_transfer_self_echo(&me, &me, true, 1));
        assert!(!is_file_transfer_self_echo(&me, &me, true, 0));
        assert!(!is_file_transfer_self_echo(&other, &me, false, 3));

        // Broadcast / absent recipient -> public + sync-tracked
        assert_eq!(
            plan_incoming_file_delivery(None, &me, false),
            Some(IncomingFileDeliveryPlan {
                is_private_message: false,
                should_track_for_sync: true
            })
        );
        assert_eq!(
            plan_incoming_file_delivery(Some(&BROADCAST_RECIPIENT_ID), &me, true),
            Some(IncomingFileDeliveryPlan {
                is_private_message: false,
                should_track_for_sync: true
            })
        );
        // Directed to us (non-RSR) -> private, never sync-tracked
        assert_eq!(
            plan_incoming_file_delivery(Some(&me), &me, false),
            Some(IncomingFileDeliveryPlan {
                is_private_message: true,
                should_track_for_sync: false
            })
        );
        // Directed RSR or directed to another peer -> dropped
        assert_eq!(plan_incoming_file_delivery(Some(&me), &me, true), None);
        assert_eq!(plan_incoming_file_delivery(Some(&other), &me, false), None);
    }

    #[test]
    fn announcement_preflight_returns_dual_preimages_across_padding_boundary() {
        let noise_key = [0x33u8; 32];
        let signing_key = [0x44u8; 32];
        let derived = short_peer_id_bytes(&noise_key);
        let claimed_hex = bitchat_wire::short_peer_id_hex(&noise_key);
        // Make payload large enough so unpadded unsigned frame falls between 240..255 bytes
        // where signing_block_size(n) = 256 differs from optimal_block_size(n) = 512.
        let announcement = AnnouncementPacket {
            nickname: "n".repeat(160),
            noise_public_key: noise_key.to_vec(),
            signing_public_key: signing_key.to_vec(),
            direct_neighbors: None,
            capabilities: None,
            bridge_geohash: None,
            unknown_tlvs: Vec::new(),
        };
        let packet = BitchatPacket {
            version: 1,
            packet_type: MessageType::Announce as u8,
            sender_id: derived.to_vec(),
            recipient_id: None,
            timestamp: 1_700_000_000_000,
            payload: announcement.encode().unwrap(),
            signature: Some(vec![0x55; 64]),
            ttl: 3,
            route: None,
            is_rsr: false,
            wire_payload: Some(bitchat_wire::WirePayloadEncoding::Uncompressed),
        };

        let preflight =
            preflight_announcement_identity(&packet, &claimed_hex, 1_700_000_000_000, false)
                .expect("valid preflight");
        assert_eq!(preflight.signing_preimages.len(), 2);
        assert_eq!(
            preflight.canonical_signing_bytes,
            preflight.signing_preimages[0]
        );
        // Unpadded frame is 252 bytes: legacy signing_block_size(252)=512 (pad 260>255 -> 252),
        // while optimal_block_size(252)=256 (pad 4 -> 256).
        assert_eq!(preflight.signing_preimages[0].len(), 252);
        assert_eq!(preflight.signing_preimages[1].len(), 256);
    }
}
