use thiserror::Error;

/// Errors returned by `bitchat-nostr` operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NostrError {
    #[error("invalid bech32 format: {0}")]
    InvalidBech32(&'static str),

    #[error("invalid hex string")]
    InvalidHex,

    #[error("invalid private key")]
    InvalidPrivateKey,

    #[error("invalid public key")]
    InvalidPublicKey,

    #[error("invalid signature")]
    InvalidSignature,

    #[error("invalid nonce length")]
    InvalidNonceLength,

    #[error("invalid plaintext length")]
    InvalidPlaintextLength,

    #[error("unsupported NIP-44 version: {0}")]
    UnsupportedNip44Version(u8),

    #[error("invalid ciphertext or payload")]
    InvalidCiphertext,

    #[error("invalid MAC")]
    InvalidMac,

    #[error("invalid NIP-44 padding")]
    InvalidPadding,

    #[error("invalid UTF-8")]
    InvalidUtf8,

    #[error("invalid Nostr event: {0}")]
    InvalidEvent(&'static str),

    #[error("invalid JSON: {0}")]
    InvalidJson(String),

    #[error("cryptographic failure")]
    CryptographicFailure,

    #[error("invalid embedded bitchat1 payload: {0}")]
    InvalidEmbeddedPayload(&'static str),

    #[error("invalid geohash")]
    InvalidGeohash,

    #[error("invalid relay URL")]
    InvalidRelayUrl,

    #[error("proof-of-work mining failed for difficulty {0}")]
    PowMiningFailed(u32),
}
