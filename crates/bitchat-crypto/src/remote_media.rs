use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use bitchat_wire::{
    decode_remote_media_key, RemoteMediaDescriptor, REMOTE_MEDIA_KEY_BYTES,
    REMOTE_MEDIA_MAX_PLAINTEXT_BYTES,
};

pub const REMOTE_MEDIA_NONCE_BYTES: usize = 12;
pub const REMOTE_MEDIA_TAG_BYTES: usize = 16;
pub const REMOTE_MEDIA_OVERHEAD_BYTES: usize = REMOTE_MEDIA_NONCE_BYTES + REMOTE_MEDIA_TAG_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RemoteMediaError {
    #[error("remote media payload is empty")]
    EmptyPayload,
    #[error("remote media payload exceeds 2 MiB maximum")]
    PayloadTooLarge,
    #[error("invalid 32-byte AES-256-GCM media key")]
    InvalidKey,
    #[error("encrypted remote media could not be decrypted")]
    InvalidCiphertext,
    #[error("encrypted blob SHA-256 did not match descriptor")]
    CipherHashMismatch,
    #[error("encrypted or decrypted byte size did not match descriptor")]
    SizeMismatch,
    #[error("decrypted plaintext SHA-256 did not match descriptor")]
    PlainHashMismatch,
    #[error("system CSPRNG failure")]
    RngFailure,
}

/// Encrypted remote media blob and descriptor metadata produced by `seal_remote_media`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedRemoteMedia {
    /// Combined `nonce (12B) || ciphertext || GCM tag (16B)` uploaded to Blossom.
    pub blob: Vec<u8>,
    /// Lowercase hex SHA-256 of `blob`.
    pub cipher_sha256: String,
    /// Base64URL-encoded (no padding) 32-byte AES-256-GCM key.
    pub key: String,
    /// Lowercase hex SHA-256 of the original plaintext bytes.
    pub plain_sha256: String,
    /// Plaintext byte length.
    pub size_bytes: u32,
}

impl SealedRemoteMedia {
    pub fn into_descriptor(
        self,
        url: String,
        mime_type: String,
        file_name: String,
    ) -> RemoteMediaDescriptor {
        RemoteMediaDescriptor {
            url,
            key: self.key,
            cipher_sha256: self.cipher_sha256,
            plain_sha256: self.plain_sha256,
            mime_type,
            file_name,
            size_bytes: self.size_bytes,
        }
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Encrypts `plaintext` with a fresh cryptographically random 256-bit AES-GCM key and 96-bit nonce.
pub fn seal_remote_media(plaintext: &[u8]) -> Result<SealedRemoteMedia, RemoteMediaError> {
    if plaintext.is_empty() {
        return Err(RemoteMediaError::EmptyPayload);
    }
    if plaintext.len() > REMOTE_MEDIA_MAX_PLAINTEXT_BYTES {
        return Err(RemoteMediaError::PayloadTooLarge);
    }
    let mut key = Zeroizing::new([0u8; REMOTE_MEDIA_KEY_BYTES]);
    let mut nonce = [0u8; REMOTE_MEDIA_NONCE_BYTES];
    getrandom::getrandom(&mut *key).map_err(|_| RemoteMediaError::RngFailure)?;
    getrandom::getrandom(&mut nonce).map_err(|_| RemoteMediaError::RngFailure)?;
    seal_remote_media_with_key_and_nonce(plaintext, &key, &nonce)
}

/// Deterministic encryption helper using caller-supplied 32-byte key and 12-byte nonce (for KATs/vectors).
pub fn seal_remote_media_with_key_and_nonce(
    plaintext: &[u8],
    key: &[u8; REMOTE_MEDIA_KEY_BYTES],
    nonce: &[u8; REMOTE_MEDIA_NONCE_BYTES],
) -> Result<SealedRemoteMedia, RemoteMediaError> {
    if plaintext.is_empty() {
        return Err(RemoteMediaError::EmptyPayload);
    }
    if plaintext.len() > REMOTE_MEDIA_MAX_PLAINTEXT_BYTES {
        return Err(RemoteMediaError::PayloadTooLarge);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| RemoteMediaError::InvalidKey)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(nonce), plaintext)
        .map_err(|_| RemoteMediaError::InvalidCiphertext)?;

    let mut blob = Vec::with_capacity(REMOTE_MEDIA_NONCE_BYTES + ciphertext.len());
    blob.extend_from_slice(nonce);
    blob.extend_from_slice(&ciphertext);

    Ok(SealedRemoteMedia {
        cipher_sha256: sha256_hex(&blob),
        key: URL_SAFE_NO_PAD.encode(key),
        plain_sha256: sha256_hex(plaintext),
        size_bytes: plaintext.len() as u32,
        blob,
    })
}

/// Verifies blob length, ciphertext SHA-256, AES-256-GCM tag, plaintext length, and plaintext SHA-256
/// before returning the decrypted media bytes.
pub fn open_remote_media(
    blob: &[u8],
    descriptor: &RemoteMediaDescriptor,
) -> Result<Vec<u8>, RemoteMediaError> {
    if blob.is_empty() {
        return Err(RemoteMediaError::InvalidCiphertext);
    }
    let expected_plain_len = descriptor.size_bytes as usize;
    if expected_plain_len == 0 {
        return Err(RemoteMediaError::SizeMismatch);
    }
    if expected_plain_len > REMOTE_MEDIA_MAX_PLAINTEXT_BYTES {
        return Err(RemoteMediaError::PayloadTooLarge);
    }
    if blob.len() != expected_plain_len.saturating_add(REMOTE_MEDIA_OVERHEAD_BYTES) {
        return Err(RemoteMediaError::SizeMismatch);
    }

    let key = Zeroizing::new(
        decode_remote_media_key(&descriptor.key).ok_or(RemoteMediaError::InvalidKey)?,
    );

    let actual_cipher_hash = sha256_hex(blob);
    let expected_cipher_hash = descriptor.cipher_sha256.to_ascii_lowercase();
    if actual_cipher_hash.len() != expected_cipher_hash.len()
        || !bool::from(
            actual_cipher_hash
                .as_bytes()
                .ct_eq(expected_cipher_hash.as_bytes()),
        )
    {
        return Err(RemoteMediaError::CipherHashMismatch);
    }

    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| RemoteMediaError::InvalidKey)?;
    let nonce = Nonce::from_slice(&blob[..REMOTE_MEDIA_NONCE_BYTES]);
    let plaintext = cipher
        .decrypt(nonce, &blob[REMOTE_MEDIA_NONCE_BYTES..])
        .map_err(|_| RemoteMediaError::InvalidCiphertext)?;

    if plaintext.len() != expected_plain_len {
        return Err(RemoteMediaError::SizeMismatch);
    }
    let actual_plain_hash = sha256_hex(&plaintext);
    let expected_plain_hash = descriptor.plain_sha256.to_ascii_lowercase();
    if actual_plain_hash.len() != expected_plain_hash.len()
        || !bool::from(
            actual_plain_hash
                .as_bytes()
                .ct_eq(expected_plain_hash.as_bytes()),
        )
    {
        return Err(RemoteMediaError::PlainHashMismatch);
    }
    Ok(plaintext)
}
