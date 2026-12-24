//! Generic at-rest ChaCha20-Poly1305 sealed-envelope codec (`[magic] || nonce(12) || ct || tag(16)`)
//! and standalone XChaCha20-Poly1305 AEAD helpers matching iOS `SealedEnvelope` / CryptoKit utilities.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, XChaCha20Poly1305, XNonce};

use crate::error::CryptoError;
use crate::keys::random_bytes;

pub const SEALED_ENVELOPE_NONCE_LEN: usize = 12;
pub const SEALED_ENVELOPE_TAG_LEN: usize = 16;
pub const XCHACHA20_NONCE_LEN: usize = 24;
pub const XCHACHA20_TAG_LEN: usize = 16;

/// Seals `plaintext` into `[magic] || nonce(12) || ciphertext || tag(16)` using ChaCha20-Poly1305
/// and a fresh CSPRNG 12-byte nonce.
pub fn sealed_envelope_seal(
    magic: &[u8],
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = [0u8; SEALED_ENVELOPE_NONCE_LEN];
    random_bytes(&mut nonce)?;
    sealed_envelope_seal_with_nonce(magic, key, &nonce, aad, plaintext)
}

/// Deterministic sealed-envelope encoder with explicit 12-byte `nonce`.
pub fn sealed_envelope_seal_with_nonce(
    magic: &[u8],
    key: &[u8; 32],
    nonce: &[u8; SEALED_ENVELOPE_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let ct_and_tag = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::CryptographicFailure)?;
    let mut out = Vec::with_capacity(magic.len() + SEALED_ENVELOPE_NONCE_LEN + ct_and_tag.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct_and_tag);
    Ok(out)
}

/// Opens a `[magic] || nonce(12) || ciphertext || tag(16)` sealed envelope.
/// When `fallback_to_empty_aad` is `true` and `!aad.is_empty()`, retries decryption with empty
/// AAD if decryption with `aad` fails (matching iOS migration compatibility for legacy unauthenticated-AAD stores).
pub fn sealed_envelope_open(
    magic: &[u8],
    key: &[u8; 32],
    aad: &[u8],
    blob: &[u8],
    fallback_to_empty_aad: bool,
) -> Result<Vec<u8>, CryptoError> {
    let min_len = magic.len() + SEALED_ENVELOPE_NONCE_LEN + SEALED_ENVELOPE_TAG_LEN;
    if blob.len() < min_len || !blob.starts_with(magic) {
        return Err(CryptoError::InvalidCiphertext);
    }
    let nonce_start = magic.len();
    let ct_start = nonce_start + SEALED_ENVELOPE_NONCE_LEN;
    let nonce = Nonce::from_slice(&blob[nonce_start..ct_start]);
    let ct = &blob[ct_start..];
    let cipher = ChaCha20Poly1305::new(key.into());
    match cipher.decrypt(nonce, Payload { msg: ct, aad }) {
        Ok(pt) => Ok(pt),
        Err(_) if fallback_to_empty_aad && !aad.is_empty() => cipher
            .decrypt(nonce, Payload { msg: ct, aad: &[] })
            .map_err(|_| CryptoError::DecryptionFailed),
        Err(_) => Err(CryptoError::DecryptionFailed),
    }
}

/// Seals `plaintext` with standalone XChaCha20-Poly1305 returning `nonce(24) || ciphertext || tag(16)`.
pub fn xchacha20poly1305_seal(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = [0u8; XCHACHA20_NONCE_LEN];
    random_bytes(&mut nonce)?;
    xchacha20poly1305_seal_with_nonce(key, &nonce, aad, plaintext)
}

/// Deterministic standalone XChaCha20-Poly1305 seal returning `nonce(24) || ciphertext || tag(16)`.
pub fn xchacha20poly1305_seal_with_nonce(
    key: &[u8; 32],
    nonce: &[u8; XCHACHA20_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let ct_and_tag = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::CryptographicFailure)?;
    let mut out = Vec::with_capacity(XCHACHA20_NONCE_LEN + ct_and_tag.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct_and_tag);
    Ok(out)
}

/// Opens a standalone XChaCha20-Poly1305 blob formatted as `nonce(24) || ciphertext || tag(16)`.
pub fn xchacha20poly1305_open(
    key: &[u8; 32],
    aad: &[u8],
    blob: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if blob.len() < XCHACHA20_NONCE_LEN + XCHACHA20_TAG_LEN {
        return Err(CryptoError::InvalidCiphertext);
    }
    let nonce = XNonce::from_slice(&blob[..XCHACHA20_NONCE_LEN]);
    let ct = &blob[XCHACHA20_NONCE_LEN..];
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| CryptoError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_envelope_and_xchacha_roundtrip_aad_fallback_and_tamper_reject() {
        let key = [0x37u8; 32];
        let magic = b"BENV1";
        let blob = sealed_envelope_seal(magic, &key, b"store-v1", b"secret state").unwrap();
        assert_eq!(
            sealed_envelope_open(magic, &key, b"store-v1", &blob, false).unwrap(),
            b"secret state"
        );
        // Wrong AAD rejected when fallback is false.
        assert_eq!(
            sealed_envelope_open(magic, &key, b"other-aad", &blob, false),
            Err(CryptoError::DecryptionFailed)
        );
        // Legacy empty-AAD blob opens via fallback_to_empty_aad = true.
        let legacy = sealed_envelope_seal(magic, &key, b"", b"legacy").unwrap();
        assert_eq!(
            sealed_envelope_open(magic, &key, b"store-v1", &legacy, true).unwrap(),
            b"legacy"
        );
        // Bad magic fails closed.
        assert_eq!(
            sealed_envelope_open(b"WRONG", &key, b"store-v1", &blob, false),
            Err(CryptoError::InvalidCiphertext)
        );

        // XChaCha20-Poly1305 roundtrip and bitflip tamper detection.
        let mut xblob = xchacha20poly1305_seal(&key, b"aad", b"hello xchacha").unwrap();
        assert_eq!(
            xchacha20poly1305_open(&key, b"aad", &xblob).unwrap(),
            b"hello xchacha"
        );
        let last = xblob.len() - 1;
        xblob[last] ^= 0x01;
        assert_eq!(
            xchacha20poly1305_open(&key, b"aad", &xblob),
            Err(CryptoError::DecryptionFailed)
        );
    }
}
