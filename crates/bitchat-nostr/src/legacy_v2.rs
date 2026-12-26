use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

use crate::error::NostrError;
use crate::keys::{ecdh_compressed_with_parity, random_bytes};

pub const LEGACY_V2_PREFIX: &str = "v2:";
pub const MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES: usize = 87_472;
/// Ceiling for BitChat legacy `v2:` envelopes carrying large group messages (Android 640 KiB
/// headroom over 60,000 × 4-byte UTF-8 code points across three Base64 layers).
pub const MAX_LEGACY_V2_CIPHERTEXT_BYTES: usize = 640 * 1024;
const LEGACY_HKDF_INFO: &[u8] = b"nip44-v2";

/// Derive the 32-byte XChaCha20-Poly1305 key from the 33-byte compressed ECDH shared point.
///
/// Uses `HKDF-SHA256(salt = [], ikm = shared_point_33, info = "nip44-v2", len = 32)`,
/// matching deployed BitChat iOS and Android clients byte-for-byte.
pub fn derive_legacy_v2_key(compressed_shared_point: &[u8; 33]) -> Result<[u8; 32], NostrError> {
    let hkdf = Hkdf::<Sha256>::new(Some(&[]), compressed_shared_point);
    let mut key = [0u8; 32];
    hkdf.expand(LEGACY_HKDF_INFO, &mut key)
        .map_err(|_| NostrError::CryptographicFailure)?;
    Ok(key)
}

/// Encrypt UTF-8 plaintext using BitChat's legacy `v2:` XChaCha20-Poly1305 format:
/// `"v2:" + base64url_nopad(nonce24 || ciphertext || tag16)` under the standard 87,472 B ceiling.
pub fn encrypt_legacy_v2(
    plaintext: &str,
    sender_private_key: &[u8],
    recipient_xonly_pubkey: &[u8],
) -> Result<String, NostrError> {
    encrypt_legacy_v2_with_limit(
        plaintext,
        sender_private_key,
        recipient_xonly_pubkey,
        MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
    )
}

/// Encrypt UTF-8 plaintext using BitChat's legacy `v2:` format with an explicit envelope byte limit
/// (e.g. `MAX_LEGACY_V2_CIPHERTEXT_BYTES` for oversized group envelopes).
pub fn encrypt_legacy_v2_with_limit(
    plaintext: &str,
    sender_private_key: &[u8],
    recipient_xonly_pubkey: &[u8],
    max_ciphertext_bytes: usize,
) -> Result<String, NostrError> {
    let mut nonce24 = [0u8; 24];
    random_bytes(&mut nonce24)?;
    encrypt_legacy_v2_with_nonce_and_limit(
        plaintext,
        sender_private_key,
        recipient_xonly_pubkey,
        &nonce24,
        max_ciphertext_bytes,
    )
}

/// Deterministic encryption helper with explicit 24-byte nonce (for tests).
pub fn encrypt_legacy_v2_with_nonce(
    plaintext: &str,
    sender_private_key: &[u8],
    recipient_xonly_pubkey: &[u8],
    nonce24: &[u8; 24],
) -> Result<String, NostrError> {
    encrypt_legacy_v2_with_nonce_and_limit(
        plaintext,
        sender_private_key,
        recipient_xonly_pubkey,
        nonce24,
        MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
    )
}

/// Deterministic encryption helper with explicit 24-byte nonce and explicit envelope byte ceiling.
pub fn encrypt_legacy_v2_with_nonce_and_limit(
    plaintext: &str,
    sender_private_key: &[u8],
    recipient_xonly_pubkey: &[u8],
    nonce24: &[u8; 24],
    max_ciphertext_bytes: usize,
) -> Result<String, NostrError> {
    if plaintext.is_empty() {
        return Err(NostrError::InvalidPlaintextLength);
    }
    let mut shared =
        ecdh_compressed_with_parity(sender_private_key, recipient_xonly_pubkey, false)?;
    let mut key = derive_legacy_v2_key(&shared)?;
    shared.zeroize();

    let cipher = XChaCha20Poly1305::new((&key).into());
    key.zeroize();

    let ct_and_tag = cipher
        .encrypt(XNonce::from_slice(nonce24), plaintext.as_bytes())
        .map_err(|_| NostrError::CryptographicFailure)?;

    let mut combined = Vec::with_capacity(24 + ct_and_tag.len());
    combined.extend_from_slice(nonce24);
    combined.extend_from_slice(&ct_and_tag);

    let envelope = format!("{LEGACY_V2_PREFIX}{}", URL_SAFE_NO_PAD.encode(&combined));
    if envelope.len() > max_ciphertext_bytes {
        return Err(NostrError::InvalidPlaintextLength);
    }
    Ok(envelope)
}

/// Decrypt a BitChat legacy `v2:` ciphertext, trying both even-Y (`0x02`) and odd-Y (`0x03`)
/// lifts of the sender's 32-byte x-only public key under the standard 87,472 B ceiling.
pub fn decrypt_legacy_v2(
    ciphertext: &str,
    recipient_private_key: &[u8],
    sender_xonly_pubkey: &[u8],
) -> Result<String, NostrError> {
    decrypt_legacy_v2_with_limit(
        ciphertext,
        recipient_private_key,
        sender_xonly_pubkey,
        MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
    )
}

/// Decrypt a BitChat legacy `v2:` ciphertext with an explicit envelope byte ceiling.
pub fn decrypt_legacy_v2_with_limit(
    ciphertext: &str,
    recipient_private_key: &[u8],
    sender_xonly_pubkey: &[u8],
    max_ciphertext_bytes: usize,
) -> Result<String, NostrError> {
    if ciphertext.len() > max_ciphertext_bytes {
        return Err(NostrError::InvalidCiphertext);
    }
    let Some(encoded) = ciphertext.strip_prefix(LEGACY_V2_PREFIX) else {
        return Err(NostrError::InvalidCiphertext);
    };
    let combined = decode_base64url_lenient(encoded)?;
    if combined.len() <= 24 + 16 {
        return Err(NostrError::InvalidCiphertext);
    }

    let nonce = XNonce::from_slice(&combined[..24]);
    let ct_and_tag = &combined[24..];

    for odd_y in [false, true] {
        let Ok(mut shared) =
            ecdh_compressed_with_parity(recipient_private_key, sender_xonly_pubkey, odd_y)
        else {
            continue;
        };
        let Ok(mut key) = derive_legacy_v2_key(&shared) else {
            shared.zeroize();
            continue;
        };
        shared.zeroize();

        let cipher = XChaCha20Poly1305::new((&key).into());
        key.zeroize();

        if let Ok(pt) = cipher.decrypt(nonce, ct_and_tag) {
            return String::from_utf8(pt).map_err(|_| NostrError::InvalidUtf8);
        }
    }

    Err(NostrError::InvalidCiphertext)
}

pub(crate) fn encode_base64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub(crate) fn decode_base64url_lenient(encoded: &str) -> Result<Vec<u8>, NostrError> {
    let trimmed = encoded.trim_end_matches('=');
    let normalized: String = trimmed
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    URL_SAFE_NO_PAD
        .decode(normalized.as_bytes())
        .map_err(|_| NostrError::InvalidCiphertext)
}
