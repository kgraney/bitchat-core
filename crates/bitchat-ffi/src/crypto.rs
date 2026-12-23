use std::sync::Mutex;

use bitchat_crypto as crypto;

use crate::{AnnouncementPacket, BitchatPacket};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CryptoError {
    #[error("invalid key length")]
    InvalidKeyLength,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid session or handshake state")]
    InvalidState,
    #[error("Noise session is not established")]
    NotEstablished,
    #[error("Noise handshake failed: {reason}")]
    HandshakeFailed { reason: String },
    #[error("AEAD decryption failed")]
    DecryptionFailed,
    #[error("invalid or truncated ciphertext")]
    InvalidCiphertext,
    #[error("replay attack detected")]
    ReplayDetected,
    #[error("cipher nonce limit exceeded")]
    NonceExceeded,
    #[error("message exceeds Noise size ceiling")]
    MessageTooLarge,
    #[error("Noise session has expired")]
    SessionExpired,
    #[error("Noise session message quota exhausted")]
    SessionExhausted,
    #[error("authenticated remote static key does not match expected peer ID")]
    PeerIdentityMismatch,
    #[error("weak or non-contributory public key")]
    WeakPublicKey,
    #[error("cryptographic failure")]
    CryptographicFailure,
}

impl From<crypto::CryptoError> for CryptoError {
    fn from(err: crypto::CryptoError) -> Self {
        match err {
            crypto::CryptoError::InvalidKeyLength => Self::InvalidKeyLength,
            crypto::CryptoError::InvalidSignature => Self::InvalidSignature,
            crypto::CryptoError::InvalidState => Self::InvalidState,
            crypto::CryptoError::NotEstablished => Self::NotEstablished,
            crypto::CryptoError::HandshakeFailed(r) => Self::HandshakeFailed {
                reason: r.to_string(),
            },
            crypto::CryptoError::DecryptionFailed => Self::DecryptionFailed,
            crypto::CryptoError::InvalidCiphertext => Self::InvalidCiphertext,
            crypto::CryptoError::ReplayDetected => Self::ReplayDetected,
            crypto::CryptoError::NonceExceeded => Self::NonceExceeded,
            crypto::CryptoError::MessageTooLarge => Self::MessageTooLarge,
            crypto::CryptoError::SessionExpired => Self::SessionExpired,
            crypto::CryptoError::SessionExhausted => Self::SessionExhausted,
            crypto::CryptoError::PeerIdentityMismatch => Self::PeerIdentityMismatch,
            crypto::CryptoError::WeakPublicKey => Self::WeakPublicKey,
            crypto::CryptoError::CryptographicFailure => Self::CryptographicFailure,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct KeypairBytes {
    pub private_key: Vec<u8>,
    pub public_key: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NoiseRole {
    Initiator,
    Responder,
}

impl From<NoiseRole> for crypto::NoiseRole {
    fn from(r: NoiseRole) -> Self {
        match r {
            NoiseRole::Initiator => Self::Initiator,
            NoiseRole::Responder => Self::Responder,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NoiseSessionState {
    Uninitialized,
    Handshaking,
    Established,
}

impl From<crypto::NoiseSessionState> for NoiseSessionState {
    fn from(s: crypto::NoiseSessionState) -> Self {
        match s {
            crypto::NoiseSessionState::Uninitialized => Self::Uninitialized,
            crypto::NoiseSessionState::Handshaking => Self::Handshaking,
            crypto::NoiseSessionState::Established => Self::Established,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OpenedOneWayMessage {
    pub plaintext: Vec<u8>,
    pub sender_static_public_key: Vec<u8>,
}

/// Thread-safe stateful BitChat Noise session exported via UniFFI (`XX` and `IK` patterns).
#[derive(uniffi::Object)]
pub struct NoiseSession {
    inner: Mutex<crypto::NoiseSession>,
}

#[uniffi::export]
impl NoiseSession {
    #[uniffi::constructor]
    pub fn new_xx(
        role: NoiseRole,
        local_static_private_key: Vec<u8>,
        expected_remote_peer_id: Option<Vec<u8>>,
        now_ms: u64,
    ) -> Result<Self, CryptoError> {
        let kp = crypto::X25519Keypair::from_private_key(&local_static_private_key)?;
        let expected = parse_optional_peer_id(expected_remote_peer_id)?;
        Ok(Self {
            inner: Mutex::new(crypto::NoiseSession::new_xx(
                role.into(),
                kp,
                expected,
                now_ms,
            )),
        })
    }

    #[uniffi::constructor]
    pub fn new_ik(
        role: NoiseRole,
        local_static_private_key: Vec<u8>,
        remote_static_public_key: Option<Vec<u8>>,
        expected_remote_peer_id: Option<Vec<u8>>,
        now_ms: u64,
    ) -> Result<Self, CryptoError> {
        let kp = crypto::X25519Keypair::from_private_key(&local_static_private_key)?;
        let remote_pub: Option<[u8; 32]> = match remote_static_public_key {
            Some(bytes) => Some(
                bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeyLength)?,
            ),
            None => None,
        };
        let expected = parse_optional_peer_id(expected_remote_peer_id)?;
        Ok(Self {
            inner: Mutex::new(crypto::NoiseSession::new_ik(
                role.into(),
                kp,
                remote_pub,
                expected,
                now_ms,
            )),
        })
    }

    pub fn state(&self) -> NoiseSessionState {
        self.inner.lock().unwrap().state().into()
    }

    pub fn is_established(&self) -> bool {
        self.inner.lock().unwrap().is_established()
    }

    pub fn remote_static_public_key(&self) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap()
            .remote_static_public_key()
            .map(|k| k.to_vec())
    }

    pub fn remote_peer_id(&self) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap()
            .remote_peer_id()
            .map(|id| id.to_vec())
    }

    pub fn handshake_hash(&self) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap()
            .handshake_hash()
            .map(|h| h.to_vec())
    }

    pub fn start_handshake(&self, now_ms: u64) -> Result<Vec<u8>, CryptoError> {
        self.inner
            .lock()
            .unwrap()
            .start_handshake(now_ms)
            .map_err(Into::into)
    }

    pub fn process_handshake_message(
        &self,
        message: Vec<u8>,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        self.inner
            .lock()
            .unwrap()
            .process_handshake_message(&message, now_ms)
            .map_err(Into::into)
    }

    pub fn encrypt(&self, plaintext: Vec<u8>, now_ms: u64) -> Result<Vec<u8>, CryptoError> {
        self.inner
            .lock()
            .unwrap()
            .encrypt(&plaintext, now_ms)
            .map_err(Into::into)
    }

    pub fn decrypt(&self, ciphertext: Vec<u8>, now_ms: u64) -> Result<Vec<u8>, CryptoError> {
        self.inner
            .lock()
            .unwrap()
            .decrypt(&ciphertext, now_ms)
            .map_err(Into::into)
    }

    pub fn needs_renegotiation(&self, now_ms: u64) -> bool {
        self.inner.lock().unwrap().needs_renegotiation(now_ms)
    }

    pub fn reset(&self, now_ms: u64) {
        self.inner.lock().unwrap().reset(now_ms);
    }
}

fn parse_optional_peer_id(id: Option<Vec<u8>>) -> Result<Option<[u8; 8]>, CryptoError> {
    match id {
        Some(bytes) => {
            let arr: [u8; 8] = bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength)?;
            Ok(Some(arr))
        }
        None => Ok(None),
    }
}

// --- Key Generation, Ed25519, Packet Signing & Binding ---

#[uniffi::export]
pub fn crypto_generate_x25519_keypair() -> Result<KeypairBytes, CryptoError> {
    let kp = crypto::X25519Keypair::generate()?;
    Ok(KeypairBytes {
        private_key: kp.private_key_bytes().to_vec(),
        public_key: kp.public_key_bytes().to_vec(),
    })
}

#[uniffi::export]
pub fn crypto_x25519_derive_public_key(private_key: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    crypto::x25519_derive_public_key(&private_key)
        .map(|k| k.to_vec())
        .map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_validate_x25519_public_key(public_key: Vec<u8>) -> bool {
    crypto::validate_x25519_public_key(&public_key)
}

#[uniffi::export]
pub fn crypto_generate_ed25519_keypair() -> Result<KeypairBytes, CryptoError> {
    let kp = crypto::Ed25519Keypair::generate()?;
    Ok(KeypairBytes {
        private_key: kp.seed_bytes().to_vec(),
        public_key: kp.public_key_bytes().to_vec(),
    })
}

#[uniffi::export]
pub fn crypto_ed25519_derive_public_key(seed: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    crypto::ed25519_derive_public_key(&seed)
        .map(|k| k.to_vec())
        .map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_ed25519_sign(seed: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    crypto::ed25519_sign(&seed, &message)
        .map(|s| s.to_vec())
        .map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_ed25519_verify(public_key: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> bool {
    crypto::ed25519_verify(&public_key, &message, &signature)
}

#[uniffi::export]
pub fn crypto_sign_packet(
    packet: BitchatPacket,
    ed25519_seed: Vec<u8>,
) -> Result<BitchatPacket, CryptoError> {
    crypto::sign_packet(packet.into(), &ed25519_seed)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_verify_packet_signature(packet: BitchatPacket, ed25519_public_key: Vec<u8>) -> bool {
    crypto::verify_packet_signature(&packet.into(), &ed25519_public_key)
}

#[uniffi::export]
pub fn crypto_verify_announcement_binding(
    packet: BitchatPacket,
    announcement: AnnouncementPacket,
) -> bool {
    crypto::verify_announcement_binding(&packet.into(), &announcement.into())
}

#[uniffi::export]
pub fn crypto_is_qr_timestamp_fresh(
    qr_timestamp_secs: i64,
    now_secs: i64,
    max_skew_secs: i64,
) -> bool {
    crypto::is_qr_timestamp_fresh(qr_timestamp_secs, now_secs, max_skew_secs)
}

#[uniffi::export]
pub fn crypto_noise_seal_one_way_x(
    sender_static_private_key: Vec<u8>,
    recipient_static_public_key: Vec<u8>,
    prologue: Vec<u8>,
    plaintext: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    let kp = crypto::X25519Keypair::from_private_key(&sender_static_private_key)?;
    let rec_pub: [u8; 32] = recipient_static_public_key
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    crypto::seal_one_way_x(&kp, &rec_pub, &prologue, &plaintext).map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_noise_open_one_way_x(
    recipient_static_private_key: Vec<u8>,
    prologue: Vec<u8>,
    ciphertext: Vec<u8>,
) -> Result<OpenedOneWayMessage, CryptoError> {
    let kp = crypto::X25519Keypair::from_private_key(&recipient_static_private_key)?;
    let (plaintext, sender_pub) = crypto::open_one_way_x(&kp, &prologue, &ciphertext)?;
    Ok(OpenedOneWayMessage {
        plaintext,
        sender_static_public_key: sender_pub.to_vec(),
    })
}
