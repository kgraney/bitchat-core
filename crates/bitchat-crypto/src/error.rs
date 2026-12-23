use thiserror::Error;

/// Errors returned by `bitchat-crypto` operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid key length")]
    InvalidKeyLength,

    #[error("invalid signature")]
    InvalidSignature,

    #[error("invalid session or handshake state")]
    InvalidState,

    #[error("Noise session is not established")]
    NotEstablished,

    #[error("Noise session not found for peer")]
    SessionNotFound,

    #[error("Noise session generation changed")]
    SessionGenerationChanged,

    #[error("Noise handshake failed: {0}")]
    HandshakeFailed(&'static str),

    #[error("AEAD decryption failed")]
    DecryptionFailed,

    #[error("invalid or truncated ciphertext")]
    InvalidCiphertext,

    #[error("replay attack detected (duplicate or out-of-window nonce)")]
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
