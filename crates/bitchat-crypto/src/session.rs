use bitchat_wire::{
    file_transfer_limits, short_peer_id_bytes, NoisePayloadType, RECIPIENT_ID_SIZE, SENDER_ID_SIZE,
    V2_HEADER_SIZE,
};

use crate::cipher::{NoiseCipherState, TRANSPORT_CIPHERTEXT_OVERHEAD};
use crate::error::CryptoError;
use crate::handshake::{NoiseHandshakeState, NoisePattern, NoiseRole};
use crate::keys::{validate_x25519_public_key, X25519Keypair};

/// Maximum standard Noise transport plaintext size (64 KiB - 1).
pub const MAX_MESSAGE_SIZE: usize = 65_535;
/// Maximum handshake message size accepted on the wire.
pub const MAX_HANDSHAKE_MESSAGE_SIZE: usize = 2_048;
/// Session lifetime before forced expiry (24 hours in milliseconds).
pub const SESSION_TIMEOUT_MS: u64 = 86_400_000;
/// Maximum outbound messages before forced session exhaustion.
pub const MAX_MESSAGES_PER_SESSION: u64 = 1_000_000_000;

const PRIVATE_FILE_OUTER_PACKET_OVERHEAD: usize =
    V2_HEADER_SIZE + SENDER_ID_SIZE + RECIPIENT_ID_SIZE;

/// Maximum plaintext size allowed for the explicit BitChat `.privateFile` typed-payload extension.
pub const MAX_PRIVATE_FILE_PLAINTEXT_SIZE: usize = file_transfer_limits::MAX_FRAMED_FILE_BYTES
    - PRIVATE_FILE_OUTER_PACKET_OVERHEAD
    - TRANSPORT_CIPHERTEXT_OVERHEAD;

/// Maximum ciphertext size allowed for `.privateFile` transport decryption.
pub const MAX_PRIVATE_FILE_CIPHERTEXT_SIZE: usize =
    MAX_PRIVATE_FILE_PLAINTEXT_SIZE + TRANSPORT_CIPHERTEXT_OVERHEAD;

/// Lifecycle state of a `NoiseSession`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseSessionState {
    Uninitialized,
    Handshaking,
    Established,
}

/// Sans-I/O BitChat Noise session (`Noise_XX_25519_ChaChaPoly_SHA256` by default)
/// with explicit clock (`now_ms`), peer-ID binding enforcement, 1024-packet replay
/// protection, and private-file size extension validation.
pub struct NoiseSession {
    role: NoiseRole,
    pattern: NoisePattern,
    state: NoiseSessionState,
    expected_remote_peer_id: Option<[u8; 8]>,
    local_static: X25519Keypair,
    initial_remote_static: Option<[u8; 32]>,
    handshake: Option<NoiseHandshakeState>,
    send_cipher: Option<NoiseCipherState>,
    receive_cipher: Option<NoiseCipherState>,
    remote_static_public_key: Option<[u8; 32]>,
    handshake_hash: Option<[u8; 32]>,
    message_count: u64,
    session_start_ms: u64,
    last_activity_ms: u64,
}

impl NoiseSession {
    /// Create a new Noise XX session (the standard BitChat peer-to-peer mesh handshake).
    ///
    /// If `expected_remote_peer_id` is provided, handshake completion MUST authenticate a
    /// remote X25519 static key whose `short_peer_id_bytes` matches, or completion fails
    /// with `CryptoError::PeerIdentityMismatch` without exposing transport ciphers.
    pub fn new_xx(
        role: NoiseRole,
        local_static: X25519Keypair,
        expected_remote_peer_id: Option<[u8; 8]>,
        now_ms: u64,
    ) -> Self {
        Self {
            role,
            pattern: NoisePattern::XX,
            state: NoiseSessionState::Uninitialized,
            expected_remote_peer_id,
            local_static,
            initial_remote_static: None,
            handshake: None,
            send_cipher: None,
            receive_cipher: None,
            remote_static_public_key: None,
            handshake_hash: None,
            message_count: 0,
            session_start_ms: now_ms,
            last_activity_ms: now_ms,
        }
    }

    /// Create a new Noise IK session (for peers whose static key is known upfront).
    ///
    /// When `remote_static` is supplied for a responder, only an initiator that authenticates
    /// with exactly that key can complete the handshake (`CryptoError::PeerIdentityMismatch`
    /// otherwise).
    pub fn new_ik(
        role: NoiseRole,
        local_static: X25519Keypair,
        remote_static: Option<[u8; 32]>,
        expected_remote_peer_id: Option<[u8; 8]>,
        now_ms: u64,
    ) -> Self {
        Self {
            role,
            pattern: NoisePattern::IK,
            state: NoiseSessionState::Uninitialized,
            expected_remote_peer_id,
            local_static,
            initial_remote_static: remote_static,
            handshake: None,
            send_cipher: None,
            receive_cipher: None,
            remote_static_public_key: None,
            handshake_hash: None,
            message_count: 0,
            session_start_ms: now_ms,
            last_activity_ms: now_ms,
        }
    }

    pub fn state(&self) -> NoiseSessionState {
        self.state
    }

    pub fn is_established(&self) -> bool {
        self.state == NoiseSessionState::Established
    }

    pub fn remote_static_public_key(&self) -> Option<[u8; 32]> {
        self.remote_static_public_key
    }

    /// Derived 8-byte short peer ID of the authenticated remote static key (`SHA-256(rs)[..8]`).
    pub fn remote_peer_id(&self) -> Option<[u8; 8]> {
        self.remote_static_public_key
            .map(|pk| short_peer_id_bytes(&pk))
    }

    /// 32-byte Noise handshake hash (`h`) cloned before handshake zeroization;
    /// used as a generation-unique local session binding token.
    pub fn handshake_hash(&self) -> Option<[u8; 32]> {
        self.handshake_hash
    }

    /// Reset the session back to `Uninitialized`, zeroizing and dropping any in-progress
    /// handshake or established transport ciphers.
    pub fn reset(&mut self, now_ms: u64) {
        self.state = NoiseSessionState::Uninitialized;
        self.handshake = None;
        self.send_cipher = None;
        self.receive_cipher = None;
        self.remote_static_public_key = None;
        self.handshake_hash = None;
        self.message_count = 0;
        self.session_start_ms = now_ms;
        self.last_activity_ms = now_ms;
    }

    /// Begin the handshake. Initiators return message 1 (`-> e` for XX); responders return empty Vec.
    /// On any error, the session remains cleanly in `Uninitialized`.
    pub fn start_handshake(&mut self, now_ms: u64) -> Result<Vec<u8>, CryptoError> {
        if self.state != NoiseSessionState::Uninitialized {
            return Err(CryptoError::InvalidState);
        }
        // For IK initiators, eagerly enforce peer-ID binding BEFORE encrypting our static key to rs.
        if self.pattern == NoisePattern::IK && self.role == NoiseRole::Initiator {
            if let (Some(rs), Some(expected_id)) =
                (self.initial_remote_static, self.expected_remote_peer_id)
            {
                if short_peer_id_bytes(&rs) != expected_id {
                    return Err(CryptoError::PeerIdentityMismatch);
                }
            }
        }
        let mut hs = NoiseHandshakeState::new(
            self.pattern,
            self.role,
            &[],
            Some(self.local_static.clone()),
            self.initial_remote_static,
        )?;

        let msg = if self.role == NoiseRole::Initiator {
            hs.write_message(&[])?
        } else {
            Vec::new()
        };

        self.handshake = Some(hs);
        self.state = NoiseSessionState::Handshaking;
        self.session_start_ms = now_ms;
        self.last_activity_ms = now_ms;
        Ok(msg)
    }

    /// Process an inbound handshake message, returning the optional outbound reply message.
    ///
    /// Transitions to `Established` once the final handshake message is sent or received
    /// and passes peer-ID binding verification. Failed inbound messages are transactional
    /// (leaving an in-progress handshake uncorrupted); failed peer-ID binding resets the
    /// session cleanly back to `Uninitialized` without exposing transport ciphers.
    pub fn process_handshake_message(
        &mut self,
        message: &[u8],
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        if message.len() > MAX_HANDSHAKE_MESSAGE_SIZE {
            return Err(CryptoError::MessageTooLarge);
        }

        let lazy_init =
            self.state == NoiseSessionState::Uninitialized && self.role == NoiseRole::Responder;
        let mut hs = if lazy_init {
            NoiseHandshakeState::new(
                self.pattern,
                self.role,
                &[],
                Some(self.local_static.clone()),
                self.initial_remote_static,
            )?
        } else if self.state == NoiseSessionState::Handshaking {
            let Some(hs) = self.handshake.take() else {
                return Err(CryptoError::InvalidState);
            };
            hs
        } else {
            return Err(CryptoError::InvalidState);
        };

        // Anyone can send a well-formed message under their own static key. Keep the state from
        // before this message so that one failing the peer binding leaves the genuine message usable.
        let before_message = (!lazy_init).then(|| hs.clone_state());

        if let Err(err) = hs.read_message(message) {
            if !lazy_init {
                // `read_message` is transactional, so `hs` is uncorrupted and remains usable.
                self.handshake = Some(hs);
            }
            return Err(err);
        }

        let response = if hs.is_complete() {
            None
        } else {
            match hs.write_message(&[]) {
                Ok(r) => Some(r),
                Err(err) => {
                    self.handshake = before_message;
                    return Err(err);
                }
            }
        };

        if hs.is_complete() {
            if let Err(err) = self.complete_handshake(hs) {
                // `state` is untouched: still `Handshaking`, or `Uninitialized` when this message
                // was the first one.
                self.handshake = before_message;
                return Err(err);
            }
        } else {
            self.state = NoiseSessionState::Handshaking;
            self.handshake = Some(hs);
        }

        if lazy_init {
            self.session_start_ms = now_ms;
        }
        self.last_activity_ms = now_ms;
        Ok(response)
    }

    fn complete_handshake(&mut self, hs: NoiseHandshakeState) -> Result<(), CryptoError> {
        let pair = hs.into_transport(true)?;

        // Enforce peer-ID binding BEFORE exposing transport ciphers!
        if let Some(expected_id) = self.expected_remote_peer_id {
            let Some(rs) = pair.remote_static_public_key else {
                return Err(CryptoError::PeerIdentityMismatch);
            };
            if short_peer_id_bytes(&rs) != expected_id {
                return Err(CryptoError::PeerIdentityMismatch);
            }
        }

        if self.initial_remote_static.is_some()
            && pair.remote_static_public_key != self.initial_remote_static
        {
            return Err(CryptoError::PeerIdentityMismatch);
        }

        self.send_cipher = Some(pair.send_cipher);
        self.receive_cipher = Some(pair.receive_cipher);
        self.remote_static_public_key = pair.remote_static_public_key;
        self.handshake_hash = Some(pair.handshake_hash);
        self.state = NoiseSessionState::Established;
        Ok(())
    }

    /// Whether the session can no longer encrypt: older than `SESSION_TIMEOUT_MS` or out of
    /// message quota. [`Self::encrypt`] refuses every message once this is `true`.
    pub fn is_spent(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.session_start_ms) > SESSION_TIMEOUT_MS
            || self.message_count >= MAX_MESSAGES_PER_SESSION
    }

    /// Encrypt a transport payload (`<4B BE nonce><ciphertext><16B tag>`).
    pub fn encrypt(&mut self, plaintext: &[u8], now_ms: u64) -> Result<Vec<u8>, CryptoError> {
        if now_ms.saturating_sub(self.session_start_ms) > SESSION_TIMEOUT_MS {
            return Err(CryptoError::SessionExpired);
        }
        if self.message_count >= MAX_MESSAGES_PER_SESSION {
            return Err(CryptoError::SessionExhausted);
        }

        let is_private_file =
            is_private_file_prefix(plaintext) && plaintext.len() <= MAX_PRIVATE_FILE_PLAINTEXT_SIZE;
        if plaintext.len() > MAX_MESSAGE_SIZE && !is_private_file {
            return Err(CryptoError::MessageTooLarge);
        }

        if self.state != NoiseSessionState::Established {
            return Err(CryptoError::NotEstablished);
        }
        let cipher = self
            .send_cipher
            .as_mut()
            .ok_or(CryptoError::NotEstablished)?;

        let encrypted = cipher.encrypt_with_ad(&[], plaintext)?;
        self.message_count += 1;
        self.last_activity_ms = now_ms;
        Ok(encrypted)
    }

    /// Decrypt a transport ciphertext (`<4B BE nonce><ciphertext><16B tag>`).
    ///
    /// Enforces replay window protection, session timeout, and verifies that payloads
    /// above the standard 64 KiB Noise ceiling are strictly `.privateFile` typed payloads.
    pub fn decrypt(&mut self, ciphertext: &[u8], now_ms: u64) -> Result<Vec<u8>, CryptoError> {
        if now_ms.saturating_sub(self.session_start_ms) > SESSION_TIMEOUT_MS {
            return Err(CryptoError::SessionExpired);
        }
        if ciphertext.len() > MAX_PRIVATE_FILE_CIPHERTEXT_SIZE {
            return Err(CryptoError::MessageTooLarge);
        }

        if self.state != NoiseSessionState::Established {
            return Err(CryptoError::NotEstablished);
        }
        let cipher = self
            .receive_cipher
            .as_mut()
            .ok_or(CryptoError::NotEstablished)?;

        let plaintext = cipher.decrypt_with_ad(&[], ciphertext)?;
        if plaintext.len() > MAX_MESSAGE_SIZE && !is_private_file_prefix(&plaintext) {
            return Err(CryptoError::MessageTooLarge);
        }

        self.last_activity_ms = now_ms;
        Ok(plaintext)
    }

    /// Whether the session should proactively rekey (at >= 90% of lifetime or message quota, or idle > 24h).
    pub fn needs_renegotiation(&self, now_ms: u64) -> bool {
        let msg_threshold = (MAX_MESSAGES_PER_SESSION * 9) / 10;
        if self.message_count >= msg_threshold {
            return true;
        }
        if now_ms.saturating_sub(self.last_activity_ms) > SESSION_TIMEOUT_MS {
            return true;
        }
        let age_threshold = (SESSION_TIMEOUT_MS * 9) / 10;
        now_ms.saturating_sub(self.session_start_ms) > age_threshold
    }
}

/// One-way authenticated encryption using `Noise_X_25519_ChaChaPoly_SHA256` (e.g. courier envelopes).
pub fn seal_one_way_x(
    sender_static: &X25519Keypair,
    recipient_static_public_key: &[u8; 32],
    prologue: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if !validate_x25519_public_key(recipient_static_public_key) {
        return Err(CryptoError::WeakPublicKey);
    }
    let mut hs = NoiseHandshakeState::new(
        NoisePattern::X,
        NoiseRole::Initiator,
        prologue,
        Some(sender_static.clone()),
        Some(*recipient_static_public_key),
    )?;
    hs.write_message(plaintext)
}

/// Decrypt a one-way `Noise_X_25519_ChaChaPoly_SHA256` message, returning `(plaintext, sender_static_public_key)`.
pub fn open_one_way_x(
    recipient_static: &X25519Keypair,
    prologue: &[u8],
    ciphertext: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), CryptoError> {
    let mut hs = NoiseHandshakeState::new(
        NoisePattern::X,
        NoiseRole::Responder,
        prologue,
        Some(recipient_static.clone()),
        None,
    )?;
    let plaintext = hs.read_message(ciphertext)?;
    let sender_pub = hs
        .remote_static_public_key()
        .ok_or(CryptoError::HandshakeFailed("missing sender static key"))?;
    Ok((plaintext, sender_pub))
}

fn is_private_file_prefix(plaintext: &[u8]) -> bool {
    matches!(
        plaintext.first().copied(),
        Some(b) if b == NoisePayloadType::PrivateFile.as_u8()
            || b == NoisePayloadType::PRERELEASE_PRIVATE_FILE_RAW
    )
}
