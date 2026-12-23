//! Multi-peer Noise XX session manager, handshake collision & recovery orchestration,
//! inbound decrypt-failure classification, and bounded early-ciphertext buffering.
//!
//! Shared across Android (`NoiseSessionManager.kt`, `MessageHandler.kt`) and iOS
//! (`NoiseSessionManager.swift`, `BLENoisePacketHandler.swift`).

use std::collections::{HashMap, HashSet};

use bitchat_wire::short_peer_id_bytes;

use crate::error::CryptoError;
use crate::handshake::NoiseRole;
use crate::keys::X25519Keypair;
use crate::session::{NoiseSession, NoiseSessionState, MAX_PRIVATE_FILE_CIPHERTEXT_SIZE};

/// Timeout for an in-progress Noise XX handshake before sweep expiration (10 seconds).
pub const HANDSHAKE_TIMEOUT_MS: u64 = 10_000;
/// Receive-only retention window for a replaced established session (30 seconds).
pub const PREVIOUS_SESSION_LIFETIME_MS: u64 = 30_000;
/// Exact wire length of Noise XX message 1 (`-> e`, 32-byte X25519 ephemeral key).
pub const HANDSHAKE_MESSAGE_1_SIZE: usize = 32;
/// Length of the generation-binding session token (32-byte Noise handshake hash).
pub const SESSION_TOKEN_SIZE: usize = 32;

/// Maximum early post-Message-3 ciphertexts buffered per peer while awaiting responder completion.
pub const EARLY_CIPHERTEXT_MAX_PER_PEER: usize = 4;
/// Maximum early post-Message-3 ciphertexts buffered globally across all peers.
pub const EARLY_CIPHERTEXT_MAX_GLOBAL: usize = 32;
/// Maximum aggregate early ciphertext bytes buffered globally (1 max private file + 256 KiB).
pub const EARLY_CIPHERTEXT_MAX_BYTES: usize = MAX_PRIVATE_FILE_CIPHERTEXT_SIZE + 256 * 1024;
/// Lifetime of buffered early ciphertexts before automatic purge (10 seconds).
pub const EARLY_CIPHERTEXT_LIFETIME_MS: u64 = HANDSHAKE_TIMEOUT_MS;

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

/// Deterministic simultaneous-initiation collision tie-breaker.
///
/// When both peers initiate simultaneously and we receive a 32-byte Message 1 while our own
/// initiator handshake is in progress:
/// - A stale local handshake ALWAYS yields (its Message 1 is lost, refusing would deadlock).
/// - Otherwise the lexicographically larger peer ID yields to become responder (`local > remote`),
///   matching Android `NoiseSessionManager.kt` and iOS `NoiseSessionManager.swift`.
pub fn should_yield_handshake_collision(
    local_peer_id: &str,
    remote_peer_id: &str,
    local_handshake_is_stale: bool,
) -> bool {
    local_handshake_is_stale || local_peer_id > remote_peer_id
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

struct ManagedSession {
    session: NoiseSession,
    is_initiator: bool,
    last_handshake_activity_ms: u64,
    handshake_msg1: Option<Vec<u8>>,
}

impl ManagedSession {
    fn is_handshaking(&self) -> bool {
        self.session.state() == NoiseSessionState::Handshaking
    }

    fn is_established(&self) -> bool {
        self.session.is_established()
    }

    fn is_handshake_stale(&self, now_ms: u64) -> bool {
        self.is_handshaking()
            && now_ms.saturating_sub(self.last_handshake_activity_ms) > HANDSHAKE_TIMEOUT_MS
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

/// Sans-I/O multi-peer Noise XX session manager with deterministic collision tie-breaking,
/// non-destructive replacement candidates, 30-second receive-only previous-session retention,
/// generation-pinned encryption/decryption, and single-retry timeout recovery tokens.
pub struct NoiseSessionManager {
    local_static: X25519Keypair,
    local_peer_id: String,
    sessions: HashMap<String, ManagedSession>,
    replacement_candidates: HashMap<String, ManagedSession>,
    previous_sessions: HashMap<String, PreviousSession>,
    retry_on_timeout_peers: HashSet<String>,
    pending_recoveries: HashMap<String, u64>,
    next_recovery_token: u64,
}

impl NoiseSessionManager {
    pub fn new(local_static: X25519Keypair, local_peer_id: String) -> Self {
        Self {
            local_static,
            local_peer_id,
            sessions: HashMap::new(),
            replacement_candidates: HashMap::new(),
            previous_sessions: HashMap::new(),
            retry_on_timeout_peers: HashSet::new(),
            pending_recoveries: HashMap::new(),
            next_recovery_token: 0,
        }
    }

    fn parse_expected_peer_id(peer_id: &str) -> Option<[u8; 8]> {
        if peer_id.len() != 16 {
            return None;
        }
        let bytes = hex::decode(peer_id).ok()?;
        bytes.try_into().ok()
    }

    fn create_session(&self, peer_id: &str, is_initiator: bool, now_ms: u64) -> ManagedSession {
        let expected_id = Self::parse_expected_peer_id(peer_id);
        let role = if is_initiator {
            NoiseRole::Initiator
        } else {
            NoiseRole::Responder
        };
        ManagedSession {
            session: NoiseSession::new_xx(role, self.local_static.clone(), expected_id, now_ms),
            is_initiator,
            last_handshake_activity_ms: now_ms,
            handshake_msg1: None,
        }
    }

    fn clear_recovery_state(&mut self, peer_id: &str) {
        self.retry_on_timeout_peers.remove(peer_id);
        self.pending_recoveries.remove(peer_id);
    }

    fn promote_replacement(&mut self, peer_id: &str, next: ManagedSession, now_ms: u64) {
        if let Some(replaced) = self.sessions.insert(peer_id.to_owned(), next) {
            if replaced.is_established() {
                self.previous_sessions.insert(
                    peer_id.to_owned(),
                    PreviousSession {
                        session: replaced.session,
                        replaced_at_ms: now_ms,
                    },
                );
            }
        }
    }

    /// Removes all sessions, candidates, previous slots, and recovery state for `peer_id`.
    pub fn remove_session(&mut self, peer_id: &str) {
        self.sessions.remove(peer_id);
        self.replacement_candidates.remove(peer_id);
        self.previous_sessions.remove(peer_id);
        self.clear_recovery_state(peer_id);
    }

    /// Zeroizes and clears all sessions across all peers (e.g., shutdown / panic wipe).
    pub fn clear(&mut self) {
        self.sessions.clear();
        self.replacement_candidates.clear();
        self.previous_sessions.clear();
        self.retry_on_timeout_peers.clear();
        self.pending_recoveries.clear();
    }

    pub fn needs_sweep(&self) -> bool {
        self.sessions.values().any(ManagedSession::is_handshaking)
            || self
                .replacement_candidates
                .values()
                .any(ManagedSession::is_handshaking)
            || !self.previous_sessions.is_empty()
    }

    pub fn has_established_session(&self, peer_id: &str) -> bool {
        self.sessions
            .get(peer_id)
            .is_some_and(ManagedSession::is_established)
    }

    pub fn has_any_session(&self, peer_id: &str) -> bool {
        self.sessions.contains_key(peer_id) || self.replacement_candidates.contains_key(peer_id)
    }

    /// Returns `true` when an inbound responder handshake (either primary or replacement) is
    /// currently waiting for Message 3 from `peer_id`.
    pub fn is_awaiting_responder_handshake_completion(&self, peer_id: &str) -> bool {
        let primary_waiting = self
            .sessions
            .get(peer_id)
            .is_some_and(|s| s.is_handshaking() && !s.is_initiator);
        let candidate_waiting = self
            .replacement_candidates
            .get(peer_id)
            .is_some_and(|s| s.is_handshaking() && !s.is_initiator);
        primary_waiting || candidate_waiting
    }

    pub fn session_state(&self, peer_id: &str) -> NoiseSessionState {
        self.sessions
            .get(peer_id)
            .map_or(NoiseSessionState::Uninitialized, |s| s.session.state())
    }

    pub fn authenticated_session(&self, peer_id: &str) -> Option<AuthenticatedNoiseSession> {
        self.sessions.get(peer_id)?.authenticated()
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
    /// - When an ordinary handshake is already fresh and in progress, returns `Ok(None)`.
    pub fn initiate_handshake(
        &mut self,
        peer_id: &str,
        replace_established: bool,
        retry_on_timeout: bool,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        if let Some(existing) = self.sessions.get(peer_id) {
            if existing.is_established() {
                if !replace_established {
                    return Ok(None);
                }
                let mut candidate = self.create_session(peer_id, true, now_ms);
                let msg = candidate.session.start_handshake(now_ms)?;
                candidate.handshake_msg1 = Some(msg.clone());
                self.replacement_candidates
                    .insert(peer_id.to_owned(), candidate);
                return Ok(Some(msg));
            } else if existing.is_handshaking() {
                if !existing.is_handshake_stale(now_ms) {
                    return Ok(None);
                }
                self.remove_session(peer_id);
            } else {
                self.remove_session(peer_id);
            }
        }

        let mut session = self.create_session(peer_id, true, now_ms);
        let msg = session.session.start_handshake(now_ms)?;
        session.handshake_msg1 = Some(msg.clone());
        self.sessions.insert(peer_id.to_owned(), session);
        self.pending_recoveries.remove(peer_id);
        if retry_on_timeout {
            self.retry_on_timeout_peers.insert(peer_id.to_owned());
        } else {
            self.retry_on_timeout_peers.remove(peer_id);
        }
        Ok(Some(msg))
    }

    /// Revalidates an established session via a non-destructive replacement candidate.
    pub fn initiate_reconnect_handshake(
        &mut self,
        peer_id: &str,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        if !self.has_established_session(peer_id) {
            return Err(CryptoError::NotEstablished);
        }
        if let Some(existing_cand) = self.replacement_candidates.get(peer_id) {
            if existing_cand.is_handshaking() {
                if !existing_cand.is_handshake_stale(now_ms) {
                    return Ok(None);
                }
                self.replacement_candidates.remove(peer_id);
            }
        }
        let mut next = self.create_session(peer_id, true, now_ms);
        let msg = next.session.start_handshake(now_ms)?;
        next.handshake_msg1 = Some(msg.clone());
        self.replacement_candidates.insert(peer_id.to_owned(), next);
        Ok(Some(msg))
    }

    /// Withdraws a reconnect candidate whose exact `message1` failed to transmit.
    pub fn abandon_reconnect_handshake(&mut self, peer_id: &str, message1: &[u8]) -> bool {
        let should_remove = self
            .replacement_candidates
            .get(peer_id)
            .is_some_and(|cand| {
                cand.is_initiator
                    && cand.is_handshaking()
                    && cand.handshake_msg1.as_deref() == Some(message1)
            });
        if should_remove {
            self.replacement_candidates.remove(peer_id);
        }
        should_remove
    }

    /// Starts the single retry owned by a recovery token, or transfers it to an in-progress
    /// handshake. Returns Message 1 bytes to send, or `None` if cancelled/stale/already established.
    pub fn prepare_handshake_recovery(
        &mut self,
        peer_id: &str,
        token: u64,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        if self.pending_recoveries.get(peer_id).copied() != Some(token) {
            return None;
        }
        self.pending_recoveries.remove(peer_id);

        if let Some(current) = self.sessions.get(peer_id) {
            if current.is_established() {
                return None;
            }
            if current.is_handshaking() {
                self.retry_on_timeout_peers.insert(peer_id.to_owned());
                return None;
            }
            self.remove_session(peer_id);
        }

        let mut session = self.create_session(peer_id, true, now_ms);
        let msg = session.session.start_handshake(now_ms).ok()?;
        session.handshake_msg1 = Some(msg.clone());
        self.sessions.insert(peer_id.to_owned(), session);
        self.retry_on_timeout_peers.remove(peer_id);
        Some(msg)
    }

    /// Cancels an outstanding recovery token without starting a handshake.
    pub fn cancel_handshake_recovery(&mut self, peer_id: &str, token: u64) {
        if self.pending_recoveries.get(peer_id).copied() == Some(token) {
            self.pending_recoveries.remove(peer_id);
        }
    }

    /// Processes one inbound Noise XX handshake message from `peer_id`.
    pub fn process_handshake_message(
        &mut self,
        peer_id: &str,
        message: &[u8],
        now_ms: u64,
    ) -> Result<NoiseHandshakeProcessingResult, CryptoError> {
        let is_msg1 = message.len() == HANDSHAKE_MESSAGE_1_SIZE;
        let mut is_replacement_candidate = false;

        let mut active = if let Some(existing_cand) = self.replacement_candidates.remove(peer_id) {
            is_replacement_candidate = true;
            if is_msg1 {
                if existing_cand.is_initiator {
                    let stale = existing_cand.is_handshake_stale(now_ms);
                    if !should_yield_handshake_collision(&self.local_peer_id, peer_id, stale) {
                        // Keep our winning initiator candidate intact.
                        self.replacement_candidates
                            .insert(peer_id.to_owned(), existing_cand);
                        return Ok(NoiseHandshakeProcessingResult {
                            response: None,
                            established_now: false,
                            authenticated_remote_static_key: None,
                            authenticated_session_token: None,
                        });
                    }
                }
                self.create_session(peer_id, false, now_ms)
            } else {
                existing_cand
            }
        } else {
            let mut primary = self.sessions.remove(peer_id);

            // Simultaneous-initiation collision handling.
            if let Some(ref existing) = primary {
                if existing.is_handshaking() && existing.is_initiator && is_msg1 {
                    let stale = existing.is_handshake_stale(now_ms);
                    if should_yield_handshake_collision(&self.local_peer_id, peer_id, stale) {
                        primary = None;
                    } else {
                        self.sessions.insert(peer_id.to_owned(), primary.unwrap());
                        return Ok(NoiseHandshakeProcessingResult {
                            response: None,
                            established_now: false,
                            authenticated_remote_static_key: None,
                            authenticated_session_token: None,
                        });
                    }
                }
            }

            match primary {
                None => self.create_session(peer_id, false, now_ms),
                Some(existing) if existing.is_established() => {
                    // Put live session right back; run inbound responder as isolated candidate.
                    self.sessions.insert(peer_id.to_owned(), existing);
                    is_replacement_candidate = true;
                    self.create_session(peer_id, false, now_ms)
                }
                Some(existing)
                    if existing.is_handshaking() && !existing.is_initiator && is_msg1 =>
                {
                    // Restarted responder handshake replaces incomplete responder cleanly.
                    self.create_session(peer_id, false, now_ms)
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
                // Failed candidate is dropped (leaving any live established session untouched!).
                // Failed primary clears its retry flag as well.
                if !is_replacement_candidate {
                    self.retry_on_timeout_peers.remove(peer_id);
                }
                return Err(err);
            }
        };

        if active.is_established() {
            let remote_static = active
                .session
                .remote_static_public_key()
                .ok_or(CryptoError::HandshakeFailed("missing remote static key"))?;
            if let Some(expected_id) = Self::parse_expected_peer_id(peer_id) {
                if short_peer_id_bytes(&remote_static) != expected_id {
                    if !is_replacement_candidate {
                        self.retry_on_timeout_peers.remove(peer_id);
                    }
                    return Err(CryptoError::PeerIdentityMismatch);
                }
            }
            let session_token = active
                .session
                .handshake_hash()
                .filter(|h| *h != [0u8; SESSION_TOKEN_SIZE])
                .ok_or(CryptoError::HandshakeFailed("missing handshake hash"))?;

            if is_replacement_candidate {
                self.promote_replacement(peer_id, active, now_ms);
            } else {
                self.sessions.insert(peer_id.to_owned(), active);
            }
            self.clear_recovery_state(peer_id);

            return Ok(NoiseHandshakeProcessingResult {
                response,
                established_now: true,
                authenticated_remote_static_key: Some(remote_static),
                authenticated_session_token: Some(session_token),
            });
        }

        // Still handshaking — store back into primary or replacement map.
        if is_replacement_candidate {
            self.replacement_candidates
                .insert(peer_id.to_owned(), active);
        } else {
            self.sessions.insert(peer_id.to_owned(), active);
        }

        Ok(NoiseHandshakeProcessingResult {
            response,
            established_now: false,
            authenticated_remote_static_key: None,
            authenticated_session_token: None,
        })
    }

    /// Expires stale primary handshakes, stale replacement candidates, and expired 30-second
    /// previous sessions. Live established sessions are NEVER touched.
    pub fn expire_stale_handshakes(&mut self, now_ms: u64) -> NoiseExpiryReport {
        let mut report = NoiseExpiryReport::default();

        let expired_primary: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.is_handshake_stale(now_ms))
            .map(|(k, _)| k.clone())
            .collect();
        for peer_id in expired_primary {
            self.sessions.remove(&peer_id);
            report.timed_out_peers.push(peer_id.clone());
            if self.retry_on_timeout_peers.remove(&peer_id) {
                self.next_recovery_token = self.next_recovery_token.saturating_add(1);
                let token = self.next_recovery_token;
                self.pending_recoveries.insert(peer_id.clone(), token);
                report
                    .recovery_requests
                    .push(NoiseHandshakeRecoveryRequest { peer_id, token });
            }
        }

        self.replacement_candidates
            .retain(|_, cand| !cand.is_handshake_stale(now_ms));

        self.previous_sessions
            .retain(|_, prev| !prev.is_expired(now_ms));

        report
    }

    /// Encrypts `plaintext` under the live established session for `peer_id`.
    pub fn encrypt(
        &mut self,
        peer_id: &str,
        plaintext: &[u8],
        now_ms: u64,
    ) -> Result<Vec<u8>, CryptoError> {
        let managed = self
            .sessions
            .get_mut(peer_id)
            .ok_or(CryptoError::SessionNotFound)?;
        if !managed.is_established() {
            return Err(CryptoError::NotEstablished);
        }
        managed.session.encrypt(plaintext, now_ms)
    }

    /// Encrypts `plaintext` ONLY if the live established session still matches `expected`.
    pub fn encrypt_for_session(
        &mut self,
        peer_id: &str,
        plaintext: &[u8],
        expected: &AuthenticatedNoiseSession,
        now_ms: u64,
    ) -> Result<Vec<u8>, CryptoError> {
        let managed = self
            .sessions
            .get_mut(peer_id)
            .ok_or(CryptoError::SessionNotFound)?;
        let current = managed.authenticated().ok_or(CryptoError::NotEstablished)?;
        if current != *expected {
            return Err(CryptoError::SessionGenerationChanged);
        }
        managed.session.encrypt(plaintext, now_ms)
    }

    /// Decrypts `ciphertext` using the live session or, for in-flight packets sent before a
    /// replacement switch, the 30-second receive-only previous session. Returns the exact
    /// generation binding of the session that decrypted the packet.
    pub fn decrypt_with_session(
        &mut self,
        peer_id: &str,
        ciphertext: &[u8],
        now_ms: u64,
    ) -> Result<NoiseDecryptionResult, CryptoError> {
        let managed = self
            .sessions
            .get_mut(peer_id)
            .ok_or(CryptoError::SessionNotFound)?;
        if !managed.is_established() {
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
                if let Some(prev) = self.previous_sessions.get_mut(peer_id) {
                    if prev.is_expired(now_ms) {
                        self.previous_sessions.remove(peer_id);
                        return Err(primary_err);
                    }
                    if let Ok(plaintext) = prev.session.decrypt(ciphertext, now_ms) {
                        if let Some(auth) = prev.authenticated() {
                            return Ok(NoiseDecryptionResult {
                                plaintext,
                                authenticated_session: auth,
                                used_previous_session: true,
                            });
                        }
                    }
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

        let peer_count = self.entries.get(peer_id).map_or(0, Vec::len);
        if peer_count >= EARLY_CIPHERTEXT_MAX_PER_PEER
            || self.total_count >= EARLY_CIPHERTEXT_MAX_GLOBAL
            || self.total_bytes.saturating_add(payload.len()) > EARLY_CIPHERTEXT_MAX_BYTES
        {
            return false;
        }

        let byte_len = payload.len();
        self.entries
            .entry(peer_id.to_owned())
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
        let Some(items) = self.entries.remove(peer_id) else {
            return Vec::new();
        };
        let bytes: usize = items.iter().map(|i| i.payload.len()).sum();
        self.total_count = self.total_count.saturating_sub(items.len());
        self.total_bytes = self.total_bytes.saturating_sub(bytes);
        items
    }

    pub fn clear_peer(&mut self, peer_id: &str) {
        if let Some(items) = self.entries.remove(peer_id) {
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
}
