//! Multi-peer Noise XX session manager, handshake collision & recovery orchestration,
//! inbound decrypt-failure classification, and bounded early-ciphertext buffering.
//!
//! Shared across Android (`NoiseSessionManager.kt`, `MessageHandler.kt`) and iOS
//! (`NoiseSessionManager.swift`, `BLENoisePacketHandler.swift`).

use std::collections::{HashMap, HashSet};

use bitchat_wire::short_peer_id_bytes;

use crate::error::CryptoError;
use crate::handshake::NoiseRole;
use crate::keys::{validate_x25519_public_key, X25519Keypair};
use crate::session::{NoiseSession, NoiseSessionState, MAX_PRIVATE_FILE_CIPHERTEXT_SIZE};

/// Timeout for an in-progress initiator Noise XX handshake before sweep expiration (10 seconds).
pub const HANDSHAKE_TIMEOUT_MS: u64 = 10_000;
/// Timeout for an in-progress responder Noise XX handshake & quarantine rollback deadline (20 seconds, iOS).
pub const HANDSHAKE_RESPONDER_TIMEOUT_MS: u64 = 20_000;
/// Post-rollback anti-DoS cooldown suppressing fresh `msg1` against a restored live session (60 seconds).
pub const QUARANTINE_ROLLBACK_COOLDOWN_MS: u64 = 60_000;
/// Post-initiator completion grace window suppressing crossed `msg1` from the higher-ID peer (1 second).
pub const INITIATOR_COMPLETION_GRACE_MS: u64 = 1_000;
/// Recommended retry delay after handshake collision rollback (200 ms).
pub const HANDSHAKE_COLLISION_RECOVERY_DELAY_MS: u64 = 200;
/// Recommended retry delay after handshake rate-limit rejection (60 seconds).
pub const HANDSHAKE_RATE_LIMIT_RECOVERY_DELAY_MS: u64 = 60_000;
/// Minimum gap between recovery handshakes for unconfirmed replacements with one peer (60 seconds).
///
/// Message 1 is unauthenticated, so this also bounds how often a forged one makes us transmit.
pub const REPLACEMENT_RECOVERY_INTERVAL_MS: u64 = 60_000;
/// Recovery handshakes requested for one unconfirmed replacement before giving up.
pub const REPLACEMENT_RECOVERY_MAX_ATTEMPTS: u32 = 5;
/// Receive-only retention window for a replaced established session (30 seconds).
pub const PREVIOUS_SESSION_LIFETIME_MS: u64 = 30_000;
/// Exact wire length of Noise XX message 1 (`-> e`, 32-byte X25519 ephemeral key).
pub const HANDSHAKE_MESSAGE_1_SIZE: usize = 32;
/// Length of the generation-binding session token (32-byte Noise handshake hash).
pub const SESSION_TOKEN_SIZE: usize = 32;

/// Maximum responder handshakes awaiting Message 3 across all peers.
///
/// Message 1 is unauthenticated and its sender ID is spoofable, so without a ceiling one radio can
/// allocate an unbounded number of sessions within a single `HANDSHAKE_TIMEOUT_MS` window.
pub const MAX_PENDING_RESPONDER_HANDSHAKES: usize = 64;

/// Maximum early post-Message-3 ciphertexts buffered per peer while awaiting responder completion.
pub const EARLY_CIPHERTEXT_MAX_PER_PEER: usize = 4;
/// Maximum early post-Message-3 ciphertexts buffered globally across all peers.
pub const EARLY_CIPHERTEXT_MAX_GLOBAL: usize = 32;
/// Maximum aggregate early ciphertext bytes buffered globally (1 max private file + 256 KiB).
pub const EARLY_CIPHERTEXT_MAX_BYTES: usize = MAX_PRIVATE_FILE_CIPHERTEXT_SIZE + 256 * 1024;
/// Lifetime of buffered early ciphertexts before automatic purge (10 seconds; iOS uses 20 seconds).
pub const EARLY_CIPHERTEXT_LIFETIME_MS: u64 = HANDSHAKE_TIMEOUT_MS;
pub const EARLY_CIPHERTEXT_LIFETIME_IOS_MS: u64 = HANDSHAKE_RESPONDER_TIMEOUT_MS;

/// Why a quarantined prior Noise transport was restored back to the primary slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseSessionRestoreReason {
    /// Responder failed terminally (e.g., identity mismatch) with no pending convergence retry.
    Terminal,
    /// Responder timed out or failed transiently and a local convergence retry is pending.
    PendingConvergence,
}

/// Notification that a quarantined established transport was restored on rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseRestoredSession {
    pub peer_id: String,
    pub authenticated_session: AuthenticatedNoiseSession,
    pub reason: NoiseSessionRestoreReason,
}

/// Atomic generation snapshot of an authenticated Noise session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedNoiseSession {
    pub remote_static_key: [u8; 32],
    pub session_token: [u8; 32],
}

/// Result of processing one inbound Noise handshake message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseHandshakeProcessingResult {
    /// Outbound Noise handshake response bytes to send to the peer, if any.
    pub response: Option<Vec<u8>>,
    /// `true` iff this exact message completed authentication of a session generation.
    pub established_now: bool,
    /// Bound remote static key (present iff `established_now`).
    pub authenticated_remote_static_key: Option<[u8; 32]>,
    /// Handshake hash token identifying that exact generation (present iff `established_now`).
    pub authenticated_session_token: Option<[u8; 32]>,
}

/// Plaintext plus atomic generation binding of the session that decrypted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseDecryptionResult {
    pub plaintext: Vec<u8>,
    pub authenticated_session: AuthenticatedNoiseSession,
    /// `true` if decrypted by the 30-second receive-only previous session rather than live slot.
    pub used_previous_session: bool,
}

/// One automatic retry request owed when an ordinary handshake times out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseHandshakeRecoveryRequest {
    pub peer_id: String,
    pub token: u64,
}

/// Sweep report returned by [`NoiseSessionManager::expire_stale_handshakes`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NoiseExpiryReport {
    pub timed_out_peers: Vec<String>,
    pub recovery_requests: Vec<NoiseHandshakeRecoveryRequest>,
    pub restored_sessions: Vec<NoiseRestoredSession>,
}

/// Prescribed action when decrypting an inbound `NOISE_ENCRYPTED` packet fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseDecryptFailureAction {
    /// Attacker-controlled failure (forged/replayed/malformed/oversized): drop without clearing
    /// the live session.
    DropOnly,
    /// Arrived out of order while responder awaits Message 3: buffer in [`EarlyCiphertextBuffer`].
    DeferEarlyCiphertext,
    /// No session exists yet for this peer: trigger a new outbound Noise handshake.
    InitiateHandshake,
    /// Local session lifecycle failure (`SessionExpired`/`SessionExhausted`/`NonceExceeded`):
    /// clear the dead session and initiate a fresh handshake.
    ClearSessionAndRehandshake,
}

/// Normalizes a Noise session slot key matching iOS `PeerID.toShort()`:
/// - Strips optional `"noise:"` prefix
/// - If the bare ID is 64 valid hex chars (32-byte static key), hashes it to its 16-char
///   lowercase hex short peer ID (`SHA-256(pk)[..8]`)
/// - Otherwise lowercases the bare ID.
pub fn normalize_noise_slot_key(peer_id: &str) -> String {
    let bare = peer_id.strip_prefix("noise:").unwrap_or(peer_id);
    if bare.len() == 64 {
        if let Ok(bytes) = hex::decode(bare) {
            if bytes.len() == 32 {
                return bitchat_wire::short_peer_id_hex(&bytes);
            }
        }
    }
    bare.to_ascii_lowercase()
}

/// Deterministic simultaneous-initiation collision tie-breaker.
///
/// When both peers initiate simultaneously and we receive a 32-byte Message 1 while our own
/// initiator handshake is in progress:
/// - A stale local handshake ALWAYS yields (its Message 1 is lost, refusing would deadlock).
/// - Otherwise the lexicographically larger normalized short peer ID yields to become responder
///   (`local > remote`), matching Android `NoiseSessionManager.kt` and iOS `NoiseSessionManager.swift`.
pub fn should_yield_handshake_collision(
    local_peer_id: &str,
    remote_peer_id: &str,
    local_handshake_is_stale: bool,
) -> bool {
    if local_handshake_is_stale {
        return true;
    }
    let local_bare = local_peer_id
        .strip_prefix("noise:")
        .unwrap_or(local_peer_id);
    let remote_bare = remote_peer_id
        .strip_prefix("noise:")
        .unwrap_or(remote_peer_id);
    if local_bare.len() != 64 && remote_bare.len() != 64 {
        return local_bare
            .bytes()
            .map(|b| b.to_ascii_lowercase())
            .gt(remote_bare.bytes().map(|b| b.to_ascii_lowercase()));
    }
    normalize_noise_slot_key(local_peer_id) > normalize_noise_slot_key(remote_peer_id)
}

/// Classifies an inbound `NOISE_ENCRYPTED` decryption failure into a safe recovery action.
///
/// Guarantees:
/// - A deferred retry NEVER tears down an active session.
/// - Attacker-controlled packet errors (`DecryptionFailed`, `InvalidCiphertext`, `ReplayDetected`,
///   `MessageTooLarge`, `PeerIdentityMismatch`, `WeakPublicKey`) NEVER clear a live session.
/// - While awaiting responder Message 3, early `NotEstablished`/`DecryptionFailed`/`ReplayDetected`
///   packets are deferred into the bounded early-ciphertext buffer.
pub fn classify_decrypt_failure(
    err: &CryptoError,
    awaiting_responder_completion: bool,
    is_deferred_retry: bool,
    has_any_session: bool,
) -> NoiseDecryptFailureAction {
    if is_deferred_retry {
        return NoiseDecryptFailureAction::DropOnly;
    }

    match err {
        CryptoError::SessionNotFound | CryptoError::NotEstablished => {
            if awaiting_responder_completion {
                NoiseDecryptFailureAction::DeferEarlyCiphertext
            } else if !has_any_session {
                NoiseDecryptFailureAction::InitiateHandshake
            } else {
                NoiseDecryptFailureAction::DropOnly
            }
        }
        CryptoError::DecryptionFailed | CryptoError::ReplayDetected => {
            if awaiting_responder_completion {
                NoiseDecryptFailureAction::DeferEarlyCiphertext
            } else {
                NoiseDecryptFailureAction::DropOnly
            }
        }
        CryptoError::InvalidCiphertext
        | CryptoError::MessageTooLarge
        | CryptoError::PeerIdentityMismatch
        | CryptoError::WeakPublicKey
        | CryptoError::InvalidKeyLength
        | CryptoError::InvalidSignature
        | CryptoError::HandshakeFailed(_)
        | CryptoError::SessionGenerationChanged => NoiseDecryptFailureAction::DropOnly,
        CryptoError::SessionExpired
        | CryptoError::SessionExhausted
        | CryptoError::NonceExceeded
        | CryptoError::InvalidState
        | CryptoError::CryptographicFailure => {
            if awaiting_responder_completion {
                NoiseDecryptFailureAction::DropOnly
            } else {
                NoiseDecryptFailureAction::ClearSessionAndRehandshake
            }
        }
    }
}

/// Static-key binding implied by the peer ID a session is keyed by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerBinding {
    /// 16-hex short ID: `SHA-256(static key)[..8]`.
    Short([u8; 8]),
    /// 64-hex ID: the X25519 static key itself.
    Full([u8; 32]),
}

impl PeerBinding {
    /// Fails closed: an ID that cannot be bound to a static key must not start a handshake,
    /// because its completion would authenticate whichever key the remote side presented.
    fn parse(peer_id: &str) -> Result<Self, CryptoError> {
        let bare = peer_id.strip_prefix("noise:").unwrap_or(peer_id);
        let bytes = hex::decode(bare).map_err(|_| CryptoError::PeerIdentityMismatch)?;
        if let Ok(short) = <[u8; 8]>::try_from(bytes.as_slice()) {
            return Ok(Self::Short(short));
        }
        <[u8; 32]>::try_from(bytes.as_slice())
            .map(Self::Full)
            .map_err(|_| CryptoError::PeerIdentityMismatch)
    }

    fn short_id(&self) -> [u8; 8] {
        match self {
            Self::Short(id) => *id,
            Self::Full(key) => short_peer_id_bytes(key),
        }
    }

    fn matches(&self, remote_static: &[u8; 32]) -> bool {
        match self {
            Self::Short(id) => short_peer_id_bytes(remote_static) == *id,
            Self::Full(key) => key == remote_static,
        }
    }
}

struct ManagedSession {
    session: NoiseSession,
    /// Preserves full 32-byte static-key pinning when a session is created from a 64-hex peer ID
    /// even if subsequent mesh handshake messages arrive under the 16-hex short ID.
    binding: PeerBinding,
    is_initiator: bool,
    last_handshake_activity_ms: u64,
    /// Hard deadline of a responder. A repeated Message 1 inherits it instead of extending it, so
    /// forged ones cannot hold the slot; iOS quarantine rollback uses the same deadline.
    hard_handshake_deadline_ms: Option<u64>,
    handshake_msg1: Option<Vec<u8>>,
}

impl ManagedSession {
    fn is_handshaking(&self) -> bool {
        self.session.state() == NoiseSessionState::Handshaking
    }

    fn is_established(&self) -> bool {
        self.session.is_established()
    }

    fn is_past_hard_deadline(&self, now_ms: u64) -> bool {
        self.hard_handshake_deadline_ms.is_some_and(|deadline| {
            now_ms > deadline || deadline.saturating_sub(now_ms) > HANDSHAKE_RESPONDER_TIMEOUT_MS
        })
    }

    /// Deadline a responder replacing this handshake must keep, if this is a responder too.
    fn inherited_responder_deadline(&self, now_ms: u64) -> Option<u64> {
        if self.is_initiator {
            None
        } else {
            self.hard_handshake_deadline_ms.filter(|&deadline| {
                now_ms <= deadline
                    && deadline.saturating_sub(now_ms) <= HANDSHAKE_RESPONDER_TIMEOUT_MS
            })
        }
    }

    fn is_handshake_stale(&self, now_ms: u64) -> bool {
        if !self.is_handshaking() {
            return false;
        }
        self.is_past_hard_deadline(now_ms)
            || now_ms < self.last_handshake_activity_ms
            || now_ms.saturating_sub(self.last_handshake_activity_ms) > HANDSHAKE_TIMEOUT_MS
    }

    fn is_handshake_stale_with_mode(&self, now_ms: u64, ios_quarantine_mode: bool) -> bool {
        if !self.is_handshaking() {
            return false;
        }
        if self.is_past_hard_deadline(now_ms) || now_ms < self.last_handshake_activity_ms {
            return true;
        }
        let timeout = if ios_quarantine_mode && !self.is_initiator {
            HANDSHAKE_RESPONDER_TIMEOUT_MS
        } else {
            HANDSHAKE_TIMEOUT_MS
        };
        now_ms.saturating_sub(self.last_handshake_activity_ms) > timeout
    }

    fn authenticated(&self) -> Option<AuthenticatedNoiseSession> {
        if !self.is_established() {
            return None;
        }
        let remote_static_key = self.session.remote_static_public_key()?;
        let session_token = self.session.handshake_hash()?;
        if session_token == [0u8; SESSION_TOKEN_SIZE] {
            return None;
        }
        Some(AuthenticatedNoiseSession {
            remote_static_key,
            session_token,
        })
    }
}

struct QuarantinedTransport {
    session: NoiseSession,
    binding: PeerBinding,
    rollback_deadline_ms: u64,
}

impl QuarantinedTransport {
    fn authenticated(&self) -> Option<AuthenticatedNoiseSession> {
        let remote_static_key = self.session.remote_static_public_key()?;
        let session_token = self.session.handshake_hash()?;
        if session_token == [0u8; SESSION_TOKEN_SIZE] {
            return None;
        }
        Some(AuthenticatedNoiseSession {
            remote_static_key,
            session_token,
        })
    }
}

struct PreviousSession {
    session: NoiseSession,
    replaced_at_ms: u64,
}

impl PreviousSession {
    fn is_expired(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.replaced_at_ms) >= PREVIOUS_SESSION_LIFETIME_MS
    }

    fn authenticated(&self) -> Option<AuthenticatedNoiseSession> {
        let remote_static_key = self.session.remote_static_public_key()?;
        let session_token = self.session.handshake_hash()?;
        if session_token == [0u8; SESSION_TOKEN_SIZE] {
            return None;
        }
        Some(AuthenticatedNoiseSession {
            remote_static_key,
            session_token,
        })
    }
}

/// We answered a Message 1 while keeping our established session, and have not seen Message 3.
/// The peer may already have switched keys, in which case neither side can read the other.
struct UnconfirmedReplacement {
    due_at_ms: u64,
    attempts: u32,
}

/// Sans-I/O multi-peer Noise XX session manager with deterministic collision tie-breaking,
/// 64-to-16 hex slot normalization, non-destructive replacement candidates (or iOS
/// `QuarantinedTransport` 20s rollback + 60s anti-DoS cooldown + 1s post-initiator grace),
/// 30-second receive-only previous-session retention, generation-pinned encryption/decryption,
/// and single-retry timeout recovery tokens.
pub struct NoiseSessionManager {
    local_static: X25519Keypair,
    local_peer_id: String,
    ios_quarantine_mode: bool,
    sessions: HashMap<String, ManagedSession>,
    replacement_candidates: HashMap<String, ManagedSession>,
    previous_sessions: HashMap<String, PreviousSession>,
    quarantined_transports: HashMap<String, QuarantinedTransport>,
    quarantine_rollback_cooldown_until: HashMap<String, u64>,
    recent_initiator_completion: HashMap<String, u64>,
    suppressed_initiation_recovery_at: HashMap<String, u64>,
    retry_on_timeout_peers: HashSet<String>,
    pending_recoveries: HashMap<String, u64>,
    next_recovery_token: u64,
    unconfirmed_replacements: HashMap<String, UnconfirmedReplacement>,
    last_replacement_recovery_at: HashMap<String, u64>,
}

impl NoiseSessionManager {
    pub fn new(local_static: X25519Keypair, local_peer_id: String) -> Self {
        Self {
            local_static,
            local_peer_id: normalize_noise_slot_key(&local_peer_id),
            ios_quarantine_mode: false,
            sessions: HashMap::new(),
            replacement_candidates: HashMap::new(),
            previous_sessions: HashMap::new(),
            quarantined_transports: HashMap::new(),
            quarantine_rollback_cooldown_until: HashMap::new(),
            recent_initiator_completion: HashMap::new(),
            suppressed_initiation_recovery_at: HashMap::new(),
            retry_on_timeout_peers: HashSet::new(),
            pending_recoveries: HashMap::new(),
            next_recovery_token: 0,
            unconfirmed_replacements: HashMap::new(),
            last_replacement_recovery_at: HashMap::new(),
        }
    }

    /// Creates a `NoiseSessionManager` with iOS `QuarantinedTransport` rollback (non-extendable
    /// 20s deadline, 60s anti-DoS cooldown, 1s post-initiator crossed-`msg1` suppression) enabled.
    pub fn new_ios_quarantine(local_static: X25519Keypair, local_peer_id: String) -> Self {
        let mut mgr = Self::new(local_static, local_peer_id);
        mgr.ios_quarantine_mode = true;
        mgr
    }

    pub fn set_ios_quarantine_mode(&mut self, enabled: bool) {
        self.ios_quarantine_mode = enabled;
    }

    pub fn is_ios_quarantine_mode(&self) -> bool {
        self.ios_quarantine_mode
    }

    pub fn has_quarantined_transport(&self, peer_id: &str) -> bool {
        let slot = normalize_noise_slot_key(peer_id);
        self.quarantined_transports.contains_key(&slot)
    }

    pub fn has_receive_session(&self, peer_id: &str) -> bool {
        let slot = normalize_noise_slot_key(peer_id);
        self.sessions
            .get(&slot)
            .is_some_and(ManagedSession::is_established)
            || self.quarantined_transports.contains_key(&slot)
            || self.previous_sessions.contains_key(&slot)
    }

    fn create_session(
        &self,
        peer_id: &str,
        is_initiator: bool,
        now_ms: u64,
    ) -> Result<ManagedSession, CryptoError> {
        let binding = PeerBinding::parse(peer_id)?;
        let expected_id = Some(binding.short_id());
        let role = if is_initiator {
            NoiseRole::Initiator
        } else {
            NoiseRole::Responder
        };
        Ok(ManagedSession {
            session: NoiseSession::new_xx(role, self.local_static.clone(), expected_id, now_ms),
            binding,
            is_initiator,
            last_handshake_activity_ms: now_ms,
            hard_handshake_deadline_ms: (!is_initiator)
                .then(|| now_ms.saturating_add(HANDSHAKE_RESPONDER_TIMEOUT_MS)),
            handshake_msg1: None,
        })
    }

    /// Records that `slot` answered a replacement handshake that is not confirmed yet. Repeated
    /// Message 1s do not postpone the check.
    fn note_unconfirmed_replacement(&mut self, slot: &str, now_ms: u64) {
        let earliest = self
            .last_replacement_recovery_at
            .get(slot)
            // A stamp ahead of `now_ms` (clock set back) must not postpone recovery further.
            .map_or(0, |&at| {
                at.min(now_ms)
                    .saturating_add(REPLACEMENT_RECOVERY_INTERVAL_MS)
            });
        self.unconfirmed_replacements
            .entry(slot.to_owned())
            .or_insert(UnconfirmedReplacement {
                due_at_ms: now_ms.saturating_add(HANDSHAKE_TIMEOUT_MS).max(earliest),
                attempts: 0,
            });
    }

    /// Issues recovery tokens for replacements whose Message 3 never arrived. Keeps asking, with
    /// a doubling gap, until any handshake with the peer completes or the attempts run out.
    fn collect_due_replacement_recoveries(
        &mut self,
        now_ms: u64,
        out: &mut Vec<NoiseHandshakeRecoveryRequest>,
    ) {
        let sessions = &self.sessions;
        self.unconfirmed_replacements.retain(|slot, _| {
            sessions
                .get(slot)
                .is_some_and(ManagedSession::is_established)
        });
        let mut due: Vec<String> = self
            .unconfirmed_replacements
            .iter()
            .filter(|(_, pending)| {
                let longest_wait =
                    REPLACEMENT_RECOVERY_INTERVAL_MS << REPLACEMENT_RECOVERY_MAX_ATTEMPTS;
                now_ms > pending.due_at_ms
                    || pending.due_at_ms.saturating_sub(now_ms) > longest_wait
            })
            .map(|(slot, _)| slot.clone())
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut due, String::cmp);
        for slot in due {
            if let Some(pending) = self.unconfirmed_replacements.get_mut(&slot) {
                pending.attempts += 1;
                pending.due_at_ms = now_ms
                    .saturating_add(REPLACEMENT_RECOVERY_INTERVAL_MS << (pending.attempts - 1));
                if pending.attempts >= REPLACEMENT_RECOVERY_MAX_ATTEMPTS {
                    self.unconfirmed_replacements.remove(&slot);
                }
            }
            self.last_replacement_recovery_at
                .insert(slot.clone(), now_ms);
            out.push(self.issue_recovery_token(&slot));
        }
        self.last_replacement_recovery_at.retain(|_, &mut at| {
            now_ms >= at && now_ms.saturating_sub(at) < REPLACEMENT_RECOVERY_INTERVAL_MS
        });
    }

    fn issue_recovery_token(&mut self, slot: &str) -> NoiseHandshakeRecoveryRequest {
        self.next_recovery_token = self.next_recovery_token.saturating_add(1);
        let token = self.next_recovery_token;
        self.pending_recoveries.insert(slot.to_owned(), token);
        NoiseHandshakeRecoveryRequest {
            peer_id: slot.to_owned(),
            token,
        }
    }

    /// Drops an established session that can no longer encrypt, so the peer reads as having no
    /// session and the next `initiate_handshake` starts a fresh one. A replacement handshake
    /// already in flight takes over the primary slot.
    fn retire_established_session(&mut self, slot: &str) {
        if !self.has_established_session(slot) {
            return;
        }
        self.sessions.remove(slot);
        if let Some(candidate) = self.replacement_candidates.remove(slot) {
            self.sessions.insert(slot.to_owned(), candidate);
        }
    }

    fn retire_if_spent(&mut self, slot: &str, now_ms: u64) {
        if self
            .sessions
            .get(slot)
            .is_some_and(|s| s.is_established() && s.session.is_spent(now_ms))
        {
            self.retire_established_session(slot);
        }
    }

    /// Evicts the longest-idle pending responders until one more fits under
    /// `MAX_PENDING_RESPONDER_HANDSHAKES`. Established sessions and our own outbound handshakes
    /// are never evicted. A quarantined transport behind an evicted responder is restored.
    fn make_room_for_pending_responder(&mut self, now_ms: u64) {
        loop {
            let pending = self
                .sessions
                .iter()
                .map(|entry| (false, entry))
                .chain(
                    self.replacement_candidates
                        .iter()
                        .map(|entry| (true, entry)),
                )
                .filter(|(_, (_, s))| s.is_handshaking() && !s.is_initiator);
            if pending.clone().count() < MAX_PENDING_RESPONDER_HANDSHAKES {
                return;
            }
            let Some((is_candidate, slot)) = pending
                .min_by_key(|(_, (id, s))| (s.last_handshake_activity_ms, id.as_str()))
                .map(|(is_candidate, (id, _))| (is_candidate, id.clone()))
            else {
                return;
            };
            if is_candidate {
                self.replacement_candidates.remove(&slot);
            } else {
                self.sessions.remove(&slot);
                self.restore_quarantined_transport(&slot, now_ms);
                self.retry_on_timeout_peers.remove(&slot);
            }
        }
    }

    /// Puts the transport quarantined behind a failed responder handshake back in service and arms
    /// the rollback cooldown.
    fn restore_quarantined_transport(&mut self, slot: &str, now_ms: u64) {
        let Some(q) = self.quarantined_transports.remove(slot) else {
            return;
        };
        self.sessions.insert(
            slot.to_owned(),
            ManagedSession {
                session: q.session,
                binding: q.binding,
                is_initiator: false,
                last_handshake_activity_ms: now_ms,
                hard_handshake_deadline_ms: None,
                handshake_msg1: None,
            },
        );
        self.quarantine_rollback_cooldown_until.insert(
            slot.to_owned(),
            now_ms.saturating_add(QUARANTINE_ROLLBACK_COOLDOWN_MS),
        );
    }

    fn clear_recovery_state(&mut self, slot: &str) {
        self.retry_on_timeout_peers.remove(slot);
        self.pending_recoveries.remove(slot);
        self.suppressed_initiation_recovery_at.remove(slot);
        self.unconfirmed_replacements.remove(slot);
    }

    fn promote_replacement(&mut self, slot: &str, next: ManagedSession, now_ms: u64) {
        if let Some(replaced) = self.sessions.insert(slot.to_owned(), next) {
            if replaced.is_established() {
                self.previous_sessions.insert(
                    slot.to_owned(),
                    PreviousSession {
                        session: replaced.session,
                        replaced_at_ms: now_ms,
                    },
                );
            }
        }
    }

    /// Removes all sessions, candidates, previous/quarantined slots, and recovery state for `peer_id`.
    pub fn remove_session(&mut self, peer_id: &str) {
        let slot = normalize_noise_slot_key(peer_id);
        self.sessions.remove(&slot);
        self.replacement_candidates.remove(&slot);
        self.previous_sessions.remove(&slot);
        self.quarantined_transports.remove(&slot);
        self.quarantine_rollback_cooldown_until.remove(&slot);
        self.recent_initiator_completion.remove(&slot);
        self.clear_recovery_state(&slot);
    }

    /// Zeroizes and clears all sessions across all peers (e.g., shutdown / panic wipe).
    pub fn clear(&mut self) {
        self.sessions.clear();
        self.replacement_candidates.clear();
        self.previous_sessions.clear();
        self.quarantined_transports.clear();
        self.quarantine_rollback_cooldown_until.clear();
        self.recent_initiator_completion.clear();
        self.suppressed_initiation_recovery_at.clear();
        self.retry_on_timeout_peers.clear();
        self.pending_recoveries.clear();
        self.unconfirmed_replacements.clear();
        self.last_replacement_recovery_at.clear();
    }

    pub fn needs_sweep(&self) -> bool {
        self.sessions.values().any(ManagedSession::is_handshaking)
            || self
                .replacement_candidates
                .values()
                .any(ManagedSession::is_handshaking)
            || !self.previous_sessions.is_empty()
            || !self.quarantined_transports.is_empty()
            || !self.suppressed_initiation_recovery_at.is_empty()
            || !self.unconfirmed_replacements.is_empty()
    }

    pub fn has_established_session(&self, peer_id: &str) -> bool {
        let slot = normalize_noise_slot_key(peer_id);
        self.sessions
            .get(&slot)
            .is_some_and(ManagedSession::is_established)
    }

    pub fn has_any_session(&self, peer_id: &str) -> bool {
        let slot = normalize_noise_slot_key(peer_id);
        self.sessions.contains_key(&slot)
            || self.replacement_candidates.contains_key(&slot)
            || self.quarantined_transports.contains_key(&slot)
    }

    /// Returns `true` when an inbound responder handshake (either primary or replacement) is
    /// currently waiting for Message 3 from `peer_id`.
    pub fn is_awaiting_responder_handshake_completion(&self, peer_id: &str) -> bool {
        let slot = normalize_noise_slot_key(peer_id);
        let primary_waiting = self
            .sessions
            .get(&slot)
            .is_some_and(|s| s.is_handshaking() && !s.is_initiator);
        let candidate_waiting = self
            .replacement_candidates
            .get(&slot)
            .is_some_and(|s| s.is_handshaking() && !s.is_initiator);
        primary_waiting || candidate_waiting
    }

    pub fn session_state(&self, peer_id: &str) -> NoiseSessionState {
        let slot = normalize_noise_slot_key(peer_id);
        self.sessions
            .get(&slot)
            .map_or(NoiseSessionState::Uninitialized, |s| s.session.state())
    }

    pub fn authenticated_session(&self, peer_id: &str) -> Option<AuthenticatedNoiseSession> {
        let slot = normalize_noise_slot_key(peer_id);
        self.sessions.get(&slot)?.authenticated()
    }

    pub fn remote_static_key(&self, peer_id: &str) -> Option<[u8; 32]> {
        self.authenticated_session(peer_id)
            .map(|a| a.remote_static_key)
    }

    pub fn handshake_hash(&self, peer_id: &str) -> Option<[u8; 32]> {
        self.authenticated_session(peer_id).map(|a| a.session_token)
    }

    pub fn sessions_needing_rekey(&self, now_ms: u64) -> Vec<String> {
        self.sessions
            .iter()
            .filter(|(_, s)| s.is_established() && s.session.needs_renegotiation(now_ms))
            .map(|(peer_id, _)| peer_id.clone())
            .collect()
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn replacement_candidate_count(&self) -> usize {
        self.replacement_candidates.len()
    }

    pub fn previous_session_count(&self) -> usize {
        self.previous_sessions.len()
    }

    /// Initiates a Noise XX handshake with `peer_id`.
    ///
    /// - When an established session exists and `replace_established == false`, returns `Ok(None)`.
    /// - When `replace_established == true`, runs the replacement as a candidate while keeping the
    ///   established session active until authentication completes.
    /// - When an ordinary handshake is already fresh and in progress, returns `Ok(None)`. With
    ///   `retry_on_timeout`, a recovery request follows if that is a responder that times out.
    /// - An established session past its lifetime or message quota does not count as established.
    /// - `peer_id` must be a 16-hex short ID or 64-hex static key; anything else cannot be bound to
    ///   the authenticated remote key and fails with `CryptoError::PeerIdentityMismatch`.
    pub fn initiate_handshake(
        &mut self,
        peer_id: &str,
        replace_established: bool,
        retry_on_timeout: bool,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        let slot = normalize_noise_slot_key(peer_id);
        self.retire_if_spent(&slot, now_ms);
        if let Some(existing) = self.sessions.get(&slot) {
            if existing.is_established() {
                if !replace_established {
                    return Ok(None);
                }
                let mut candidate = self.create_session(peer_id, true, now_ms)?;
                let msg = candidate.session.start_handshake(now_ms)?;
                candidate.handshake_msg1 = Some(msg.clone());
                self.quarantine_rollback_cooldown_until.remove(&slot);
                self.replacement_candidates.insert(slot, candidate);
                return Ok(Some(msg));
            } else if existing.is_handshaking() {
                if !existing.is_handshake_stale_with_mode(now_ms, self.ios_quarantine_mode) {
                    if retry_on_timeout && !existing.is_initiator {
                        self.retry_on_timeout_peers.insert(slot);
                    }
                    return Ok(None);
                }
                if self.quarantined_transports.contains_key(&slot) {
                    // Restore the live quarantined transport rather than destroying it.
                    self.sessions.remove(&slot);
                    self.restore_quarantined_transport(&slot, now_ms);
                    self.retry_on_timeout_peers.remove(&slot);
                    if !replace_established {
                        return Ok(None);
                    }
                    let mut candidate = self.create_session(peer_id, true, now_ms)?;
                    let msg = candidate.session.start_handshake(now_ms)?;
                    candidate.handshake_msg1 = Some(msg.clone());
                    self.quarantine_rollback_cooldown_until.remove(&slot);
                    self.replacement_candidates.insert(slot, candidate);
                    return Ok(Some(msg));
                }
                self.remove_session(&slot);
            } else {
                self.remove_session(&slot);
            }
        }

        let mut session = self.create_session(peer_id, true, now_ms)?;
        let msg = session.session.start_handshake(now_ms)?;
        session.handshake_msg1 = Some(msg.clone());
        self.quarantine_rollback_cooldown_until.remove(&slot);
        self.sessions.insert(slot.clone(), session);
        self.pending_recoveries.remove(&slot);
        if retry_on_timeout {
            self.retry_on_timeout_peers.insert(slot);
        } else {
            self.retry_on_timeout_peers.remove(&slot);
        }
        Ok(Some(msg))
    }

    /// Revalidates an established session via a non-destructive replacement candidate.
    pub fn initiate_reconnect_handshake(
        &mut self,
        peer_id: &str,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        let slot = normalize_noise_slot_key(peer_id);
        if !self.has_established_session(&slot) {
            return Err(CryptoError::NotEstablished);
        }
        if let Some(existing_cand) = self.replacement_candidates.get(&slot) {
            if existing_cand.is_handshaking() {
                if !existing_cand.is_handshake_stale(now_ms) {
                    return Ok(None);
                }
                self.replacement_candidates.remove(&slot);
            }
        }
        let mut next = self.create_session(peer_id, true, now_ms)?;
        let msg = next.session.start_handshake(now_ms)?;
        next.handshake_msg1 = Some(msg.clone());
        self.replacement_candidates.insert(slot, next);
        Ok(Some(msg))
    }

    /// Withdraws a reconnect candidate whose exact `message1` failed to transmit.
    pub fn abandon_reconnect_handshake(&mut self, peer_id: &str, message1: &[u8]) -> bool {
        let slot = normalize_noise_slot_key(peer_id);
        let should_remove = self.replacement_candidates.get(&slot).is_some_and(|cand| {
            cand.is_initiator
                && cand.is_handshaking()
                && cand.handshake_msg1.as_deref() == Some(message1)
        });
        if should_remove {
            self.replacement_candidates.remove(&slot);
        }
        should_remove
    }

    /// Starts the single retry owned by a recovery token, or transfers it to an in-progress
    /// handshake. An established session stays in service while a replacement runs, because the
    /// token means the peer may no longer hold its keys. Returns Message 1 bytes to send, or `None`
    /// if cancelled, stale, or superseded by a handshake that completed.
    pub fn prepare_handshake_recovery(
        &mut self,
        peer_id: &str,
        token: u64,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let slot = normalize_noise_slot_key(peer_id);
        if self.pending_recoveries.get(&slot).copied() != Some(token) {
            return None;
        }
        self.pending_recoveries.remove(&slot);
        self.retire_if_spent(&slot, now_ms);

        if let Some(current) = self.sessions.get(&slot) {
            if current.is_established() {
                let ours_in_flight = self.replacement_candidates.get(&slot).is_some_and(|c| {
                    c.is_initiator && c.is_handshaking() && !c.is_handshake_stale(now_ms)
                });
                if ours_in_flight {
                    return None;
                }
                let mut candidate = self.create_session(peer_id, true, now_ms).ok()?;
                let msg = candidate.session.start_handshake(now_ms).ok()?;
                candidate.handshake_msg1 = Some(msg.clone());
                self.replacement_candidates.insert(slot, candidate);
                return Some(msg);
            }
            if current.is_handshaking() {
                self.retry_on_timeout_peers.insert(slot);
                return None;
            }
            self.remove_session(&slot);
        }

        let mut session = self.create_session(peer_id, true, now_ms).ok()?;
        let msg = session.session.start_handshake(now_ms).ok()?;
        session.handshake_msg1 = Some(msg.clone());
        self.sessions.insert(slot.clone(), session);
        self.retry_on_timeout_peers.remove(&slot);
        Some(msg)
    }

    /// Cancels an outstanding recovery token without starting a handshake.
    pub fn cancel_handshake_recovery(&mut self, peer_id: &str, token: u64) {
        let slot = normalize_noise_slot_key(peer_id);
        if self.pending_recoveries.get(&slot).copied() == Some(token) {
            self.pending_recoveries.remove(&slot);
        }
    }

    /// Processes one inbound Noise XX handshake message from `peer_id`.
    ///
    /// Handshake packets are unauthenticated, so a message that fails to verify never discards an
    /// in-progress handshake: the genuine message can still complete it until it times out.
    /// Only an exact 32-byte Message 1 starts a responder. Other sizes are ignored while an
    /// established session has no handshake in progress (a duplicated Message 3 lands here), and
    /// rejected with `CryptoError::InvalidState` when there is no session at all.
    pub fn process_handshake_message(
        &mut self,
        peer_id: &str,
        message: &[u8],
        now_ms: u64,
    ) -> Result<NoiseHandshakeProcessingResult, CryptoError> {
        let is_msg1 = message.len() == HANDSHAKE_MESSAGE_1_SIZE;
        let mut is_replacement_candidate = false;
        // Validate original `peer_id` before normalizing slot key so 64-hex exact-key binding
        // stays strictly enforced while 64-hex and 16-hex share one session slot.
        let binding = PeerBinding::parse(peer_id)?;
        let slot = normalize_noise_slot_key(peer_id);
        let ignored = NoiseHandshakeProcessingResult {
            response: None,
            established_now: false,
            authenticated_remote_static_key: None,
            authenticated_session_token: None,
        };
        let mut displaced: Option<ManagedSession> = None;

        // iOS quarantine anti-DoS cooldown & 1s post-initiator crossed-msg1 suppression.
        // Skip suppression when an active replacement candidate already owns collision handling
        // (e.g. convergence recovery launched by the higher-ID peer during rollback cooldown).
        if self.ios_quarantine_mode
            && is_msg1
            && !self.replacement_candidates.contains_key(&slot)
            && self
                .sessions
                .get(&slot)
                .is_some_and(ManagedSession::is_established)
        {
            if let Some(&until) = self.quarantine_rollback_cooldown_until.get(&slot) {
                if now_ms < until && until.saturating_sub(now_ms) <= QUARANTINE_ROLLBACK_COOLDOWN_MS
                {
                    return Ok(ignored);
                }
                self.quarantine_rollback_cooldown_until.remove(&slot);
            }
            if self.local_peer_id < slot {
                if let Some(&until) = self.suppressed_initiation_recovery_at.get(&slot) {
                    if now_ms < until
                        && until.saturating_sub(now_ms) <= INITIATOR_COMPLETION_GRACE_MS
                    {
                        return Ok(ignored);
                    }
                    self.suppressed_initiation_recovery_at.remove(&slot);
                }
                if let Some(&completed_at) = self.recent_initiator_completion.get(&slot) {
                    if now_ms >= completed_at
                        && now_ms.saturating_sub(completed_at) < INITIATOR_COMPLETION_GRACE_MS
                    {
                        self.recent_initiator_completion.remove(&slot);
                        self.suppressed_initiation_recovery_at.insert(
                            slot,
                            completed_at.saturating_add(INITIATOR_COMPLETION_GRACE_MS),
                        );
                        return Ok(ignored);
                    }
                    self.recent_initiator_completion.remove(&slot);
                }
            }
        }

        let mut active = if let Some(existing_cand) = self.replacement_candidates.remove(&slot) {
            is_replacement_candidate = true;
            if is_msg1 {
                if existing_cand.is_initiator {
                    let stale = existing_cand.is_handshake_stale(now_ms);
                    if !should_yield_handshake_collision(&self.local_peer_id, &slot, stale) {
                        self.replacement_candidates.insert(slot, existing_cand);
                        return Ok(ignored);
                    }
                }
                let inherited = existing_cand.inherited_responder_deadline(now_ms);
                displaced = Some(existing_cand);
                let mut resp = self.create_session(peer_id, false, now_ms)?;
                if inherited.is_some() {
                    resp.hard_handshake_deadline_ms = inherited;
                }
                resp
            } else {
                existing_cand
            }
        } else {
            let mut primary = self.sessions.remove(&slot);

            // Simultaneous-initiation collision handling.
            if let Some(ref existing) = primary {
                if existing.is_handshaking() && existing.is_initiator && is_msg1 {
                    let stale = existing.is_handshake_stale(now_ms);
                    if should_yield_handshake_collision(&self.local_peer_id, &slot, stale) {
                        displaced = primary.take();
                    } else {
                        self.sessions.insert(slot, primary.unwrap());
                        return Ok(ignored);
                    }
                }
            }

            match primary {
                None if !is_msg1 => return Err(CryptoError::InvalidState),
                None => self.create_session(peer_id, false, now_ms)?,
                Some(existing) if existing.is_established() => {
                    if !is_msg1 {
                        self.sessions.insert(slot, existing);
                        return Ok(ignored);
                    }
                    if self.ios_quarantine_mode {
                        if !validate_x25519_public_key(message) {
                            self.sessions.insert(slot, existing);
                            return Err(CryptoError::WeakPublicKey);
                        }
                        let deadline = now_ms.saturating_add(HANDSHAKE_RESPONDER_TIMEOUT_MS);
                        self.quarantined_transports.insert(
                            slot.clone(),
                            QuarantinedTransport {
                                session: existing.session,
                                binding: existing.binding,
                                rollback_deadline_ms: deadline,
                            },
                        );
                        let mut resp = self.create_session(peer_id, false, now_ms)?;
                        resp.hard_handshake_deadline_ms = Some(deadline);
                        resp
                    } else {
                        self.sessions.insert(slot.clone(), existing);
                        is_replacement_candidate = true;
                        self.create_session(peer_id, false, now_ms)?
                    }
                }
                Some(existing)
                    if existing.is_handshaking() && !existing.is_initiator && is_msg1 =>
                {
                    let preserved_deadline = existing
                        .hard_handshake_deadline_ms
                        .or_else(|| {
                            self.quarantined_transports
                                .get(&slot)
                                .map(|q| q.rollback_deadline_ms)
                        })
                        .filter(|&deadline| {
                            now_ms <= deadline
                                && deadline.saturating_sub(now_ms) <= HANDSHAKE_RESPONDER_TIMEOUT_MS
                        });
                    displaced = Some(existing);
                    let mut resp = self.create_session(peer_id, false, now_ms)?;
                    if preserved_deadline.is_some() {
                        resp.hard_handshake_deadline_ms = preserved_deadline;
                    }
                    resp
                }
                Some(existing) => existing,
            }
        };

        let response = match active.session.process_handshake_message(message, now_ms) {
            Ok(resp) => {
                active.last_handshake_activity_ms = now_ms;
                resp
            }
            Err(err) => {
                let survivor = if active.is_handshaking() {
                    Some(active)
                } else {
                    displaced
                };
                match survivor {
                    Some(session) if is_replacement_candidate => {
                        self.replacement_candidates.insert(slot, session);
                    }
                    Some(session) => {
                        self.sessions.insert(slot, session);
                    }
                    None if !is_replacement_candidate => {
                        self.restore_quarantined_transport(&slot, now_ms);
                        self.retry_on_timeout_peers.remove(&slot);
                    }
                    None => {}
                }
                return Err(err);
            }
        };

        if active.is_established() {
            let remote_static = active
                .session
                .remote_static_public_key()
                .ok_or(CryptoError::HandshakeFailed("missing remote static key"))?;
            if !binding.matches(&remote_static) || !active.binding.matches(&remote_static) {
                if !is_replacement_candidate {
                    self.restore_quarantined_transport(&slot, now_ms);
                    self.retry_on_timeout_peers.remove(&slot);
                }
                return Err(CryptoError::PeerIdentityMismatch);
            }
            let session_token = active
                .session
                .handshake_hash()
                .filter(|h| *h != [0u8; SESSION_TOKEN_SIZE])
                .ok_or(CryptoError::HandshakeFailed("missing handshake hash"))?;

            let was_initiator = active.is_initiator;
            self.quarantined_transports.remove(&slot);
            self.quarantine_rollback_cooldown_until.remove(&slot);
            if is_replacement_candidate {
                self.promote_replacement(&slot, active, now_ms);
            } else {
                self.sessions.insert(slot.clone(), active);
            }
            if self.ios_quarantine_mode {
                if was_initiator {
                    self.recent_initiator_completion
                        .insert(slot.clone(), now_ms);
                } else {
                    self.recent_initiator_completion.remove(&slot);
                }
            }
            self.clear_recovery_state(&slot);

            return Ok(NoiseHandshakeProcessingResult {
                response,
                established_now: true,
                authenticated_remote_static_key: Some(remote_static),
                authenticated_session_token: Some(session_token),
            });
        }

        // Still handshaking — store back into primary or replacement map.
        if !active.is_initiator {
            self.make_room_for_pending_responder(now_ms);
            if is_replacement_candidate {
                self.note_unconfirmed_replacement(&slot, now_ms);
            }
        }
        if is_replacement_candidate {
            self.replacement_candidates.insert(slot, active);
        } else {
            self.sessions.insert(slot, active);
        }

        Ok(NoiseHandshakeProcessingResult {
            response,
            established_now: false,
            authenticated_remote_static_key: None,
            authenticated_session_token: None,
        })
    }

    /// Expires stale primary handshakes, stale replacement candidates, expired quarantined
    /// responders (restoring the prior transport + arming 60s anti-DoS cooldown), suppressed
    /// crossed-`msg1` grace timers, and expired 30-second previous sessions.
    pub fn expire_stale_handshakes(&mut self, now_ms: u64) -> NoiseExpiryReport {
        let mut report = NoiseExpiryReport::default();

        let spent: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.is_established() && s.session.is_spent(now_ms))
            .map(|(k, _)| k.clone())
            .collect();
        for slot in spent {
            self.retire_established_session(&slot);
        }

        let ios_mode = self.ios_quarantine_mode;
        let expired_primary: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.is_handshake_stale_with_mode(now_ms, ios_mode))
            .map(|(k, _)| k.clone())
            .collect();
        for slot in expired_primary {
            self.sessions.remove(&slot);
            report.timed_out_peers.push(slot.clone());
            if let Some(q) = self.quarantined_transports.remove(&slot) {
                let auth = q.authenticated();
                self.sessions.insert(
                    slot.clone(),
                    ManagedSession {
                        session: q.session,
                        binding: q.binding,
                        is_initiator: false,
                        last_handshake_activity_ms: now_ms,
                        hard_handshake_deadline_ms: None,
                        handshake_msg1: None,
                    },
                );
                self.quarantine_rollback_cooldown_until.insert(
                    slot.clone(),
                    now_ms.saturating_add(QUARANTINE_ROLLBACK_COOLDOWN_MS),
                );
                if let Some(authenticated_session) = auth {
                    report.restored_sessions.push(NoiseRestoredSession {
                        peer_id: slot.clone(),
                        authenticated_session,
                        reason: NoiseSessionRestoreReason::PendingConvergence,
                    });
                }
                self.retry_on_timeout_peers.remove(&slot);
                report
                    .recovery_requests
                    .push(self.issue_recovery_token(&slot));
            } else if self.retry_on_timeout_peers.remove(&slot) {
                report
                    .recovery_requests
                    .push(self.issue_recovery_token(&slot));
            }
        }

        let due_suppressed: Vec<String> = self
            .suppressed_initiation_recovery_at
            .iter()
            .filter(|(_, &due_at)| {
                now_ms >= due_at || due_at.saturating_sub(now_ms) > INITIATOR_COMPLETION_GRACE_MS
            })
            .map(|(k, _)| k.clone())
            .collect();
        for slot in due_suppressed {
            self.suppressed_initiation_recovery_at.remove(&slot);
            if self.has_established_session(&slot) {
                report
                    .recovery_requests
                    .push(self.issue_recovery_token(&slot));
            }
        }

        self.replacement_candidates
            .retain(|_, cand| !cand.is_handshake_stale_with_mode(now_ms, ios_mode));

        self.collect_due_replacement_recoveries(now_ms, &mut report.recovery_requests);

        self.previous_sessions
            .retain(|_, prev| !prev.is_expired(now_ms));

        self.quarantine_rollback_cooldown_until
            .retain(|_, &mut until| {
                now_ms < until && until.saturating_sub(now_ms) <= QUARANTINE_ROLLBACK_COOLDOWN_MS
            });

        report
    }

    /// Encrypts on the live session, retiring it when it reports that it is permanently unusable.
    fn encrypt_on_live_session(
        &mut self,
        slot: &str,
        plaintext: &[u8],
        now_ms: u64,
    ) -> Result<Vec<u8>, CryptoError> {
        let result = self
            .sessions
            .get_mut(slot)
            .ok_or(CryptoError::SessionNotFound)?
            .session
            .encrypt(plaintext, now_ms);
        if matches!(
            result,
            Err(CryptoError::SessionExpired
                | CryptoError::SessionExhausted
                | CryptoError::NonceExceeded)
        ) {
            self.retire_established_session(slot);
        }
        result
    }

    /// Encrypts `plaintext` under the live established session for `peer_id`.
    ///
    /// `SessionExpired`, `SessionExhausted`, and `NonceExceeded` also drop the dead session, so
    /// the caller can recover with an ordinary `initiate_handshake`.
    pub fn encrypt(
        &mut self,
        peer_id: &str,
        plaintext: &[u8],
        now_ms: u64,
    ) -> Result<Vec<u8>, CryptoError> {
        let slot = normalize_noise_slot_key(peer_id);
        let managed = self
            .sessions
            .get(&slot)
            .ok_or(CryptoError::SessionNotFound)?;
        if !managed.is_established() {
            return Err(CryptoError::NotEstablished);
        }
        self.encrypt_on_live_session(&slot, plaintext, now_ms)
    }

    /// Encrypts `plaintext` ONLY if the live established session still matches `expected`.
    pub fn encrypt_for_session(
        &mut self,
        peer_id: &str,
        plaintext: &[u8],
        expected: &AuthenticatedNoiseSession,
        now_ms: u64,
    ) -> Result<Vec<u8>, CryptoError> {
        let slot = normalize_noise_slot_key(peer_id);
        let managed = self
            .sessions
            .get(&slot)
            .ok_or(CryptoError::SessionNotFound)?;
        let current = managed.authenticated().ok_or(CryptoError::NotEstablished)?;
        if current != *expected {
            return Err(CryptoError::SessionGenerationChanged);
        }
        self.encrypt_on_live_session(&slot, plaintext, now_ms)
    }

    fn try_decrypt_fallback(
        &mut self,
        slot: &str,
        ciphertext: &[u8],
        now_ms: u64,
        include_quarantined: bool,
    ) -> Option<NoiseDecryptionResult> {
        if include_quarantined {
            if let Some(q) = self.quarantined_transports.get_mut(slot) {
                if let Ok(plaintext) = q.session.decrypt(ciphertext, now_ms) {
                    if let Some(auth) = q.authenticated() {
                        return Some(NoiseDecryptionResult {
                            plaintext,
                            authenticated_session: auth,
                            used_previous_session: true,
                        });
                    }
                }
            }
        }
        if let Some(prev) = self.previous_sessions.get_mut(slot) {
            if prev.is_expired(now_ms) {
                self.previous_sessions.remove(slot);
            } else if let Ok(plaintext) = prev.session.decrypt(ciphertext, now_ms) {
                if let Some(auth) = prev.authenticated() {
                    return Some(NoiseDecryptionResult {
                        plaintext,
                        authenticated_session: auth,
                        used_previous_session: true,
                    });
                }
            }
        }
        None
    }

    /// Decrypts `ciphertext` using the live session, receive-only quarantined transport (while an
    /// inbound responder handshakes in iOS quarantine mode), or 30-second previous session.
    pub fn decrypt_with_session(
        &mut self,
        peer_id: &str,
        ciphertext: &[u8],
        now_ms: u64,
    ) -> Result<NoiseDecryptionResult, CryptoError> {
        let slot = normalize_noise_slot_key(peer_id);
        let Some(managed) = self.sessions.get_mut(&slot) else {
            if let Some(res) = self.try_decrypt_fallback(&slot, ciphertext, now_ms, true) {
                return Ok(res);
            }
            return Err(CryptoError::SessionNotFound);
        };
        if !managed.is_established() {
            if let Some(res) = self.try_decrypt_fallback(&slot, ciphertext, now_ms, true) {
                return Ok(res);
            }
            return Err(CryptoError::NotEstablished);
        }

        match managed.session.decrypt(ciphertext, now_ms) {
            Ok(plaintext) => {
                let auth = managed.authenticated().ok_or(CryptoError::NotEstablished)?;
                Ok(NoiseDecryptionResult {
                    plaintext,
                    authenticated_session: auth,
                    used_previous_session: false,
                })
            }
            Err(primary_err) => {
                if let Some(res) = self.try_decrypt_fallback(&slot, ciphertext, now_ms, false) {
                    return Ok(res);
                }
                if primary_err == CryptoError::SessionExpired {
                    self.retire_established_session(&slot);
                }
                Err(primary_err)
            }
        }
    }
}

/// Deferred early `NOISE_ENCRYPTED` packet retained while an inbound responder handshake awaits
/// Message 3 from `peer_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredNoiseCiphertext {
    pub packet_timestamp_ms: u64,
    pub payload: Vec<u8>,
    pub received_at_ms: u64,
}

/// Bounded buffer for early post-Message-3 `NOISE_ENCRYPTED` packets delivered out of order over BLE.
///
/// Enforces per-peer (`4`), global (`32`), byte-budget (`MAX_PRIVATE_FILE_CIPHERTEXT_SIZE + 256 KiB`),
/// and lifetime (`10 s`) ceilings matching iOS `BLENoisePacketHandler.swift`.
#[derive(Debug, Clone, Default)]
pub struct EarlyCiphertextBuffer {
    entries: HashMap<String, Vec<DeferredNoiseCiphertext>>,
    total_count: usize,
    total_bytes: usize,
}

impl EarlyCiphertextBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn total_count(&self) -> usize {
        self.total_count
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn purge_expired(&mut self, now_ms: u64) {
        let mut empty_peers = Vec::new();
        for (peer, items) in &mut self.entries {
            let before_count = items.len();
            let before_bytes: usize = items.iter().map(|i| i.payload.len()).sum();
            items.retain(|i| {
                now_ms.saturating_sub(i.received_at_ms) <= EARLY_CIPHERTEXT_LIFETIME_MS
            });
            if items.len() != before_count {
                let after_bytes: usize = items.iter().map(|i| i.payload.len()).sum();
                self.total_count = self.total_count.saturating_sub(before_count - items.len());
                self.total_bytes = self
                    .total_bytes
                    .saturating_sub(before_bytes.saturating_sub(after_bytes));
            }
            if items.is_empty() {
                empty_peers.push(peer.clone());
            }
        }
        for peer in empty_peers {
            self.entries.remove(&peer);
        }
    }

    /// Buffers an early ciphertext packet if within payload, per-peer, global, and byte ceilings.
    pub fn defer(
        &mut self,
        peer_id: &str,
        packet_timestamp_ms: u64,
        payload: Vec<u8>,
        now_ms: u64,
    ) -> bool {
        if payload.len() > MAX_PRIVATE_FILE_CIPHERTEXT_SIZE {
            return false;
        }
        self.purge_expired(now_ms);
        let slot = normalize_noise_slot_key(peer_id);

        let peer_count = self.entries.get(&slot).map_or(0, Vec::len);
        if peer_count >= EARLY_CIPHERTEXT_MAX_PER_PEER
            || self.total_count >= EARLY_CIPHERTEXT_MAX_GLOBAL
            || self.total_bytes.saturating_add(payload.len()) > EARLY_CIPHERTEXT_MAX_BYTES
        {
            return false;
        }

        let byte_len = payload.len();
        self.entries
            .entry(slot)
            .or_default()
            .push(DeferredNoiseCiphertext {
                packet_timestamp_ms,
                payload,
                received_at_ms: now_ms,
            });
        self.total_count += 1;
        self.total_bytes += byte_len;
        true
    }

    /// Purges expired entries and drains all buffered early ciphertexts for `peer_id`.
    pub fn drain_for_peer(&mut self, peer_id: &str, now_ms: u64) -> Vec<DeferredNoiseCiphertext> {
        self.purge_expired(now_ms);
        let slot = normalize_noise_slot_key(peer_id);
        let Some(items) = self.entries.remove(&slot) else {
            return Vec::new();
        };
        let bytes: usize = items.iter().map(|i| i.payload.len()).sum();
        self.total_count = self.total_count.saturating_sub(items.len());
        self.total_bytes = self.total_bytes.saturating_sub(bytes);
        items
    }

    pub fn clear_peer(&mut self, peer_id: &str) {
        let slot = normalize_noise_slot_key(peer_id);
        if let Some(items) = self.entries.remove(&slot) {
            let bytes: usize = items.iter().map(|i| i.payload.len()).sum();
            self.total_count = self.total_count.saturating_sub(items.len());
            self.total_bytes = self.total_bytes.saturating_sub(bytes);
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.total_count = 0;
        self.total_bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitchat_wire::short_peer_id_hex;

    fn make_peer() -> (X25519Keypair, String) {
        let kp = X25519Keypair::generate().unwrap();
        let pid = short_peer_id_hex(kp.public_key_bytes());
        (kp, pid)
    }

    #[test]
    fn full_xx_handshake_generation_pinned_encrypt_replacement_and_previous_slot_decrypt() {
        let (alice_kp, alice_id) = make_peer();
        let (bob_kp, bob_id) = make_peer();
        let mut alice = NoiseSessionManager::new(alice_kp, alice_id.clone());
        let mut bob = NoiseSessionManager::new(bob_kp, bob_id.clone());

        let m1 = alice
            .initiate_handshake(&bob_id, false, true, 1_000)
            .unwrap()
            .expect("msg1");
        let r1 = bob
            .process_handshake_message(&alice_id, &m1, 1_010)
            .unwrap();
        assert!(!r1.established_now);
        assert!(bob.is_awaiting_responder_handshake_completion(&alice_id));

        let m2 = r1.response.expect("msg2");
        let r2 = alice
            .process_handshake_message(&bob_id, &m2, 1_020)
            .unwrap();
        assert!(r2.established_now);
        let m3 = r2.response.expect("msg3");

        // Early ciphertext arrives at Bob BEFORE Message 3 -> deferred cleanly!
        let early_ct = alice.encrypt(&bob_id, b"\x01early-dm", 1_025).unwrap();
        let early_err = bob
            .decrypt_with_session(&alice_id, &early_ct, 1_026)
            .unwrap_err();
        assert_eq!(
            classify_decrypt_failure(
                &early_err,
                bob.is_awaiting_responder_handshake_completion(&alice_id),
                false,
                bob.has_any_session(&alice_id)
            ),
            NoiseDecryptFailureAction::DeferEarlyCiphertext
        );
        let mut buf = EarlyCiphertextBuffer::new();
        assert!(buf.defer(&alice_id, 1_025, early_ct, 1_026));
        assert_eq!(buf.total_count(), 1);

        // Now Message 3 arrives -> Bob authenticates and drains deferred early ciphertext!
        let r3 = bob
            .process_handshake_message(&alice_id, &m3, 1_030)
            .unwrap();
        assert!(r3.established_now);
        assert!(!bob.is_awaiting_responder_handshake_completion(&alice_id));
        let drained = buf.drain_for_peer(&alice_id, 1_031);
        assert_eq!(drained.len(), 1);
        let dec = bob
            .decrypt_with_session(&alice_id, &drained[0].payload, 1_031)
            .unwrap();
        assert_eq!(dec.plaintext, b"\x01early-dm");
        assert!(!dec.used_previous_session);

        // Encrypt an in-flight packet under gen1 BEFORE replacement
        let alice_gen1_auth = alice.authenticated_session(&bob_id).unwrap();
        let bob_gen1_auth = bob.authenticated_session(&alice_id).unwrap();
        assert_eq!(alice_gen1_auth.session_token, bob_gen1_auth.session_token);
        let gen1_inflight = alice
            .encrypt_for_session(&bob_id, b"\x01in-flight-gen1", &alice_gen1_auth, 2_000)
            .unwrap();

        // Non-destructive reconnect handshake (gen2)
        let rm1 = alice
            .initiate_reconnect_handshake(&bob_id, 3_000)
            .unwrap()
            .expect("rm1");
        let rr1 = bob
            .process_handshake_message(&alice_id, &rm1, 3_010)
            .unwrap();
        let rr2 = alice
            .process_handshake_message(&bob_id, &rr1.response.unwrap(), 3_020)
            .unwrap();
        assert!(rr2.established_now);
        let rr3 = bob
            .process_handshake_message(&alice_id, &rr2.response.unwrap(), 3_030)
            .unwrap();
        assert!(rr3.established_now);

        // Generation-pinned encrypt with old gen1 MUST fail with SessionGenerationChanged
        assert_eq!(
            alice.encrypt_for_session(&bob_id, b"stale", &alice_gen1_auth, 3_040),
            Err(CryptoError::SessionGenerationChanged)
        );

        // In-flight gen1 packet still decrypts via previous_sessions within 30s and tags gen1!
        let dec_prev = bob
            .decrypt_with_session(&alice_id, &gen1_inflight, 10_000)
            .unwrap();
        assert_eq!(dec_prev.plaintext, b"\x01in-flight-gen1");
        assert!(dec_prev.used_previous_session);
        assert_eq!(dec_prev.authenticated_session, bob_gen1_auth);

        // After 30s sweep, previous session is evicted
        let _ = bob.expire_stale_handshakes(35_000);
        assert_eq!(bob.previous_session_count(), 0);
    }

    fn establish(
        a: &mut NoiseSessionManager,
        a_id: &str,
        b: &mut NoiseSessionManager,
        b_id: &str,
        now_ms: u64,
    ) {
        let m1 = a
            .initiate_handshake(b_id, false, false, now_ms)
            .unwrap()
            .expect("msg1");
        let m2 = b.process_handshake_message(a_id, &m1, now_ms).unwrap();
        let m3 = a
            .process_handshake_message(b_id, &m2.response.unwrap(), now_ms)
            .unwrap();
        assert!(m3.established_now);
        let done = b
            .process_handshake_message(a_id, &m3.response.unwrap(), now_ms)
            .unwrap();
        assert!(done.established_now);
    }

    fn make_managers() -> (NoiseSessionManager, String, NoiseSessionManager, String) {
        let (alice_kp, alice_id) = make_peer();
        let (bob_kp, bob_id) = make_peer();
        (
            NoiseSessionManager::new(alice_kp, alice_id.clone()),
            alice_id,
            NoiseSessionManager::new(bob_kp, bob_id.clone()),
            bob_id,
        )
    }

    #[test]
    fn expired_session_stops_counting_as_established_and_rehandshakes() {
        use crate::session::SESSION_TIMEOUT_MS;
        let at_limit = 1_000 + SESSION_TIMEOUT_MS;
        let expired = at_limit + 1;

        // At exactly the limit the session still works and blocks a redundant handshake.
        let (mut alice, alice_id, mut bob, bob_id) = make_managers();
        establish(&mut alice, &alice_id, &mut bob, &bob_id, 1_000);
        let ct = alice.encrypt(&bob_id, b"\x01ok", at_limit).unwrap();
        assert!(alice
            .initiate_handshake(&bob_id, false, false, at_limit)
            .unwrap()
            .is_none());
        assert!(alice.has_established_session(&bob_id));

        // One millisecond later both directions fail once, drop the session, and recover.
        assert_eq!(
            alice.encrypt(&bob_id, b"\x01late", expired),
            Err(CryptoError::SessionExpired)
        );
        assert!(!alice.has_established_session(&bob_id));
        let err = bob
            .decrypt_with_session(&alice_id, &ct, expired)
            .unwrap_err();
        assert_eq!(
            classify_decrypt_failure(&err, false, false, bob.has_any_session(&alice_id)),
            NoiseDecryptFailureAction::ClearSessionAndRehandshake
        );
        assert!(!bob.has_established_session(&alice_id));
        establish(&mut alice, &alice_id, &mut bob, &bob_id, expired);
        assert!(alice.encrypt(&bob_id, b"\x01new", expired + 1).is_ok());

        // A plain initiate recovers without a failed encrypt first.
        let (mut alice, alice_id, mut bob, bob_id) = make_managers();
        establish(&mut alice, &alice_id, &mut bob, &bob_id, 1_000);
        assert!(alice
            .initiate_handshake(&bob_id, false, true, expired)
            .unwrap()
            .is_some());

        // The sweep retires dead sessions without reporting a handshake timeout.
        let _ = bob.expire_stale_handshakes(at_limit);
        assert!(bob.has_established_session(&alice_id));
        assert_eq!(
            bob.expire_stale_handshakes(expired),
            NoiseExpiryReport::default()
        );
        assert!(!bob.has_any_session(&alice_id));
    }

    #[test]
    fn retiring_an_expired_session_keeps_an_in_flight_replacement() {
        use crate::session::SESSION_TIMEOUT_MS;
        let (mut alice, alice_id, mut bob, bob_id) = make_managers();
        establish(&mut alice, &alice_id, &mut bob, &bob_id, 1_000);
        let start = 1_000 + SESSION_TIMEOUT_MS;
        let m1 = alice
            .initiate_reconnect_handshake(&bob_id, start)
            .unwrap()
            .unwrap();
        let m2 = bob
            .process_handshake_message(&alice_id, &m1, start)
            .unwrap();
        assert_eq!(
            alice.encrypt(&bob_id, b"\x01late", start + 1),
            Err(CryptoError::SessionExpired)
        );
        assert_eq!(alice.replacement_candidate_count(), 0);
        assert!(alice
            .initiate_handshake(&bob_id, false, false, start + 1)
            .unwrap()
            .is_none());
        assert!(
            alice
                .process_handshake_message(&bob_id, &m2.response.unwrap(), start + 2)
                .unwrap()
                .established_now
        );
    }

    #[test]
    fn forged_handshake_messages_do_not_discard_a_handshake_in_progress() {
        let (mut alice, alice_id, mut bob, bob_id) = make_managers();
        let m1 = alice
            .initiate_handshake(&bob_id, false, true, 1_000)
            .unwrap()
            .unwrap();
        let m2 = bob
            .process_handshake_message(&alice_id, &m1, 1_001)
            .unwrap()
            .response
            .unwrap();
        // Forged Message 2 (and other sizes) at the initiator.
        for len in [96, 64, 1, 0] {
            assert!(alice
                .process_handshake_message(&bob_id, &vec![0xba; len], 1_002)
                .is_err());
            assert_eq!(alice.session_state(&bob_id), NoiseSessionState::Handshaking);
        }
        let m3 = alice
            .process_handshake_message(&bob_id, &m2, 1_003)
            .unwrap();
        assert!(m3.established_now);
        // Forged Message 3 at the responder.
        assert!(bob
            .process_handshake_message(&alice_id, &[0xba; 64], 1_004)
            .is_err());
        // An invalid (all-zero, low-order) Message 1 must not displace the pending responder.
        assert!(bob
            .process_handshake_message(&alice_id, &[0; 32], 1_004)
            .is_err());
        assert!(bob.is_awaiting_responder_handshake_completion(&alice_id));
        let m3 = m3.response.unwrap();
        assert!(
            bob.process_handshake_message(&alice_id, &m3, 1_005)
                .unwrap()
                .established_now
        );

        // A duplicated Message 3 is ignored and starts no replacement.
        let dup = bob
            .process_handshake_message(&alice_id, &m3, 1_006)
            .unwrap();
        assert_eq!((dup.response, dup.established_now), (None, false));
        assert_eq!(bob.replacement_candidate_count(), 0);
        assert!(bob.has_established_session(&alice_id));
    }

    #[test]
    fn forged_messages_neither_extend_the_timeout_nor_lose_the_retry() {
        let (mut alice, _, _, bob_id) = make_managers();
        alice
            .initiate_handshake(&bob_id, false, true, 1_000)
            .unwrap();
        assert!(alice
            .process_handshake_message(&bob_id, &[0xba; 96], 10_000)
            .is_err());
        let report = alice.expire_stale_handshakes(1_001 + HANDSHAKE_TIMEOUT_MS);
        assert_eq!(report.timed_out_peers, vec![bob_id]);
        assert_eq!(report.recovery_requests.len(), 1);
    }

    #[test]
    fn only_message_1_starts_a_responder_and_unbindable_ids_fail_closed() {
        let (mut alice, _, _, bob_id) = make_managers();
        for len in [0, 1, 31, 33, 64, 96] {
            assert_eq!(
                alice.process_handshake_message(&bob_id, &vec![9; len], 1_000),
                Err(CryptoError::InvalidState)
            );
        }
        assert!(!alice.has_any_session(&bob_id));
        for id in [
            "",
            "bob",
            "nostr_0011223344556677",
            "00112233",
            "zz11223344556677",
        ] {
            assert_eq!(
                alice.initiate_handshake(id, false, false, 1_000),
                Err(CryptoError::PeerIdentityMismatch)
            );
            assert_eq!(
                alice.process_handshake_message(id, &[9; 32], 1_000),
                Err(CryptoError::PeerIdentityMismatch)
            );
            assert!(!alice.has_any_session(id));
        }
    }

    #[test]
    fn full_static_key_ids_are_bound_to_that_exact_key() {
        let (alice_kp, alice_id) = make_peer();
        let (bob_kp, bob_id) = make_peer();
        let (mallory_kp, mallory_id) = make_peer();
        let bob_full = hex::encode(bob_kp.public_key_bytes());
        let mut alice = NoiseSessionManager::new(alice_kp, alice_id.clone());
        let mut bob = NoiseSessionManager::new(bob_kp, bob_id);
        let mut mallory = NoiseSessionManager::new(mallory_kp, mallory_id);

        let m1 = alice
            .initiate_handshake(&bob_full, false, false, 1_000)
            .unwrap()
            .unwrap();
        let forged = mallory
            .process_handshake_message(&alice_id, &m1, 1_001)
            .unwrap();
        assert_eq!(
            alice.process_handshake_message(&bob_full, &forged.response.unwrap(), 1_002),
            Err(CryptoError::PeerIdentityMismatch)
        );
        let genuine = bob
            .process_handshake_message(&alice_id, &m1, 1_003)
            .unwrap();
        assert!(
            alice
                .process_handshake_message(&bob_full, &genuine.response.unwrap(), 1_004)
                .unwrap()
                .established_now
        );
        assert!(alice.has_established_session(&bob_full));
    }

    #[test]
    fn message_1_flood_is_bounded_and_spares_live_and_outbound_sessions() {
        let (mut alice, alice_id, mut bob, bob_id) = make_managers();
        establish(&mut alice, &alice_id, &mut bob, &bob_id, 1_000);
        let (_, carol_id) = make_peer();
        alice
            .initiate_handshake(&carol_id, false, false, 1_000)
            .unwrap();
        let m1 = bob
            .initiate_reconnect_handshake(&alice_id, 2_000)
            .unwrap()
            .unwrap();
        for i in 0..500u64 {
            alice
                .process_handshake_message(&format!("{i:016x}"), &m1, 2_000 + i)
                .unwrap();
        }
        assert_eq!(
            alice.active_session_count(),
            MAX_PENDING_RESPONDER_HANDSHAKES + 2
        );
        assert!(alice.has_established_session(&bob_id));
        assert_eq!(
            alice.session_state(&carol_id),
            NoiseSessionState::Handshaking
        );
        // The newest inbound handshake survives the flood.
        assert!(alice.is_awaiting_responder_handshake_completion(&format!("{:016x}", 499)));
    }

    #[test]
    fn simultaneous_initiation_collision_and_timeout_recovery_token() {
        let (kp1, id1) = make_peer();
        let (kp2, id2) = make_peer();
        // Order deterministically so `lo_id < hi_id`
        let ((lo_kp, lo_id), (hi_kp, hi_id)) = if id1 < id2 {
            ((kp1, id1), (kp2, id2))
        } else {
            ((kp2, id2), (kp1, id1))
        };

        let mut lo = NoiseSessionManager::new(lo_kp, lo_id.clone());
        let mut hi = NoiseSessionManager::new(hi_kp, hi_id.clone());

        let m1_from_lo = lo
            .initiate_handshake(&hi_id, false, true, 1_000)
            .unwrap()
            .unwrap();
        let m1_from_hi = hi
            .initiate_handshake(&lo_id, false, true, 1_000)
            .unwrap()
            .unwrap();

        // Low ID ignores hi's msg1 (keeps initiator role)
        let lo_res = lo
            .process_handshake_message(&hi_id, &m1_from_hi, 1_005)
            .unwrap();
        assert!(lo_res.response.is_none());
        assert!(!lo_res.established_now);

        // High ID yields to lo's msg1 and responds with msg2
        let hi_res = hi
            .process_handshake_message(&lo_id, &m1_from_lo, 1_005)
            .unwrap();
        let msg2 = hi_res.response.expect("hi yielded and produced msg2");

        // Now complete handshake cleanly
        let lo_res2 = lo.process_handshake_message(&hi_id, &msg2, 1_010).unwrap();
        assert!(lo_res2.established_now);
        let hi_res2 = hi
            .process_handshake_message(&lo_id, &lo_res2.response.unwrap(), 1_015)
            .unwrap();
        assert!(hi_res2.established_now);

        // Test single-retry timeout recovery token on an unanswered handshake
        let (_other_kp, other_id) = make_peer();
        let _ = lo
            .initiate_handshake(&other_id, false, true, 2_000)
            .unwrap()
            .unwrap();
        let exp = lo.expire_stale_handshakes(12_001);
        assert_eq!(exp.timed_out_peers, vec![other_id.clone()]);
        assert_eq!(exp.recovery_requests.len(), 1);
        let req = &exp.recovery_requests[0];
        let retry_msg1 = lo
            .prepare_handshake_recovery(&req.peer_id, req.token, 12_002)
            .expect("retry msg1");
        assert_eq!(retry_msg1.len(), HANDSHAKE_MESSAGE_1_SIZE);
        // Second timeout does NOT issue another retry
        let exp2 = lo.expire_stale_handshakes(23_000);
        assert_eq!(exp2.timed_out_peers, vec![other_id]);
        assert!(exp2.recovery_requests.is_empty());
    }

    #[test]
    fn failed_replacement_never_clobbers_live_session_and_forged_ciphertext_is_drop_only() {
        let (alice_kp, alice_id) = make_peer();
        let (bob_kp, bob_id) = make_peer();
        let mut alice = NoiseSessionManager::new(alice_kp, alice_id.clone());
        let mut bob = NoiseSessionManager::new(bob_kp, bob_id.clone());

        let m1 = alice
            .initiate_handshake(&bob_id, false, false, 1_000)
            .unwrap()
            .unwrap();
        let m2 = bob
            .process_handshake_message(&alice_id, &m1, 1_001)
            .unwrap()
            .response
            .unwrap();
        let m3 = alice
            .process_handshake_message(&bob_id, &m2, 1_002)
            .unwrap()
            .response
            .unwrap();
        bob.process_handshake_message(&alice_id, &m3, 1_003)
            .unwrap();

        // Attacker injects garbage handshake message -> fails candidate, live session STILL WORKS!
        assert!(bob
            .process_handshake_message(&alice_id, &[0xde; 32], 2_000)
            .is_ok());
        assert!(bob
            .process_handshake_message(&alice_id, &[0xba; 96], 2_001)
            .is_err());
        assert!(bob.has_established_session(&alice_id));

        // Attacker injects forged ciphertext -> classify_decrypt_failure MUST say DropOnly!
        let bad_err = bob
            .decrypt_with_session(
                &alice_id,
                &[
                    0x00, 0x00, 0x00, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0,
                ],
                2_005,
            )
            .unwrap_err();
        assert_eq!(
            classify_decrypt_failure(&bad_err, false, false, true),
            NoiseDecryptFailureAction::DropOnly
        );

        // Real message from Alice still decrypts fine!
        let real_ct = alice.encrypt(&bob_id, b"\x01still-alive", 2_010).unwrap();
        let dec = bob
            .decrypt_with_session(&alice_id, &real_ct, 2_011)
            .unwrap();
        assert_eq!(dec.plaintext, b"\x01still-alive");
    }

    #[test]
    fn a_forged_reply_does_not_end_the_handshake() {
        let (alice_kp, alice_id) = make_peer();
        let (bob_kp, bob_id) = make_peer();
        let (mallory_kp, mallory_id) = make_peer();
        let mut alice = NoiseSessionManager::new(alice_kp, alice_id.clone());
        let mut bob = NoiseSessionManager::new(bob_kp, bob_id.clone());
        let mut mallory = NoiseSessionManager::new(mallory_kp, mallory_id);

        let m1 = alice
            .initiate_handshake(&bob_id, false, true, 1_000)
            .unwrap()
            .unwrap();
        let genuine = bob
            .process_handshake_message(&alice_id, &m1, 1_001)
            .unwrap();
        for _ in 0..3 {
            let forged = mallory
                .process_handshake_message(&alice_id, &m1, 1_002)
                .unwrap();
            assert_eq!(
                alice.process_handshake_message(&bob_id, &forged.response.unwrap(), 1_003),
                Err(CryptoError::PeerIdentityMismatch)
            );
            assert!(!alice.has_established_session(&bob_id));
        }
        let done = alice
            .process_handshake_message(&bob_id, &genuine.response.unwrap(), 1_004)
            .unwrap();
        assert!(done.established_now);
        assert!(
            bob.process_handshake_message(&alice_id, &done.response.unwrap(), 1_005)
                .unwrap()
                .established_now
        );
        let ct = alice.encrypt(&bob_id, b"\x01hi", 1_006).unwrap();
        assert!(bob.decrypt_with_session(&alice_id, &ct, 1_007).is_ok());
    }

    #[test]
    fn forged_replies_do_not_postpone_the_timeout_retry() {
        let (mut alice, alice_id, _, bob_id) = make_managers();
        let (mallory_kp, mallory_id) = make_peer();
        let mut mallory = NoiseSessionManager::new(mallory_kp, mallory_id);
        let m1 = alice
            .initiate_handshake(&bob_id, false, true, 1_000)
            .unwrap()
            .unwrap();
        let forged = mallory
            .process_handshake_message(&alice_id, &m1, 1_001)
            .unwrap();
        let late = 1_000 + HANDSHAKE_TIMEOUT_MS - 1;
        assert!(alice
            .process_handshake_message(&bob_id, &forged.response.unwrap(), late)
            .is_err());
        let report = alice.expire_stale_handshakes(1_001 + HANDSHAKE_TIMEOUT_MS);
        assert_eq!(report.timed_out_peers, vec![bob_id]);
        assert_eq!(report.recovery_requests.len(), 1);
    }

    #[test]
    fn evicting_a_quarantined_responder_restores_its_old_session() {
        let (mut alice, alice_id, mut bob, bob_id) = make_managers();
        establish(&mut alice, &alice_id, &mut bob, &bob_id, 1_000);
        alice.set_ios_quarantine_mode(true);
        let far = 200_000;
        assert!(alice
            .process_handshake_message(&bob_id, &[9; 32], far)
            .unwrap()
            .response
            .is_some());
        assert!(!alice.has_established_session(&bob_id));
        for i in 0..MAX_PENDING_RESPONDER_HANDSHAKES {
            alice
                .process_handshake_message(&format!("{i:016x}"), &[9; 32], far + 1)
                .unwrap();
        }
        assert!(alice.has_established_session(&bob_id));
        let ct = bob.encrypt(&alice_id, b"\x01hi", far + 2).unwrap();
        assert!(alice.decrypt_with_session(&bob_id, &ct, far + 3).is_ok());
    }
}
