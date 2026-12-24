//! Legacy password-protected mesh channel encryption (`NoiseChannelEncryption.kt` / iOS).
//!
//! Uses RFC 2898 PBKDF2-HMAC-SHA256 (100,000 iterations, channel name UTF-8 as salt, 256-bit key)
//! and AES-256-GCM (`12-byte nonce || ciphertext || 16-byte tag`), with constant-time SHA-256 key
//! commitments and zeroized key/password storage.

use std::collections::HashMap;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// PBKDF2 iteration count matching Android & iOS channel encryption.
pub const CHANNEL_PBKDF2_ITERATIONS: u32 = 100_000;
/// Derived AES-256 key length in bytes.
pub const CHANNEL_KEY_BYTES: usize = 32;
/// AES-256-GCM IV / nonce length in bytes.
pub const CHANNEL_GCM_NONCE_BYTES: usize = 12;
/// AES-256-GCM authentication tag length in bytes.
pub const CHANNEL_GCM_TAG_BYTES: usize = 16;
/// Minimum valid wire length: `12-byte nonce + 16-byte GCM tag`.
pub const CHANNEL_CIPHERTEXT_MIN_BYTES: usize = CHANNEL_GCM_NONCE_BYTES + CHANNEL_GCM_TAG_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChannelEncryptionError {
    #[error("no encryption key available for channel")]
    MissingChannelKey,
    #[error("password must not be empty")]
    EmptyPassword,
    #[error("encrypted channel payload is too short")]
    CiphertextTooShort,
    #[error("channel message encryption failed")]
    EncryptionFailed,
    #[error("channel message decryption or authentication failed")]
    DecryptionFailed,
    #[error("decrypted channel message is not valid UTF-8")]
    InvalidUtf8,
    #[error("system CSPRNG failure")]
    RngFailure,
}

/// Decoded JSON key-sharing packet exchanged over a Noise session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelKeyPacket {
    pub channel: String,
    pub password: String,
    pub timestamp_ms: Option<i64>,
}

/// Returns `true` iff `len` can hold a 12-byte GCM nonce and 16-byte authentication tag.
pub const fn is_valid_channel_ciphertext_len(len: usize) -> bool {
    len >= CHANNEL_CIPHERTEXT_MIN_BYTES
}

/// Constant-time case-insensitive ASCII equality check (used for hex commitment verification).
pub fn constant_time_ascii_eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0;
    while i < a.len() {
        let ca = a[i].to_ascii_lowercase();
        let cb = b[i].to_ascii_lowercase();
        diff |= ca ^ cb;
        i += 1;
    }
    bool::from(diff.ct_eq(&0u8))
}

/// RFC 2898 PBKDF2-HMAC-SHA256 filling `output` (used for 32-byte AES channel key derivation).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, output: &mut [u8]) {
    if output.is_empty() || iterations == 0 {
        return;
    }
    let prf_base = <HmacSha256 as Mac>::new_from_slice(password)
        .expect("HMAC-SHA256 accepts keys of any length");

    let mut block_index: u32 = 1;
    for chunk in output.chunks_mut(32) {
        let mut mac = prf_base.clone();
        mac.update(salt);
        mac.update(&block_index.to_be_bytes());
        let mut u: [u8; 32] = mac.finalize().into_bytes().into();
        let mut t = u;

        for _ in 1..iterations {
            let mut next_mac = prf_base.clone();
            next_mac.update(&u);
            u = next_mac.finalize().into_bytes().into();
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= *ui;
            }
        }

        chunk.copy_from_slice(&t[..chunk.len()]);
        u.zeroize();
        t.zeroize();
        block_index = block_index.wrapping_add(1);
    }
}

/// Derives the 256-bit AES channel key from `password` and `channel` name (UTF-8 salt)
/// using 100,000 iterations of PBKDF2-HMAC-SHA256.
pub fn derive_channel_key(
    password: &str,
    channel: &str,
) -> Result<Zeroizing<[u8; CHANNEL_KEY_BYTES]>, ChannelEncryptionError> {
    if password.is_empty() {
        return Err(ChannelEncryptionError::EmptyPassword);
    }
    let mut key = Zeroizing::new([0u8; CHANNEL_KEY_BYTES]);
    pbkdf2_hmac_sha256(
        password.as_bytes(),
        channel.as_bytes(),
        CHANNEL_PBKDF2_ITERATIONS,
        &mut *key,
    );
    Ok(key)
}

/// Computes the lowercase hex SHA-256 commitment of a 32-byte channel AES key.
pub fn channel_key_commitment(key: &[u8; CHANNEL_KEY_BYTES]) -> String {
    hex::encode(Sha256::digest(key))
}

/// Verifies `commitment_hex` against `key`'s SHA-256 commitment in constant time.
pub fn verify_channel_key_commitment(key: &[u8; CHANNEL_KEY_BYTES], commitment_hex: &str) -> bool {
    let expected = channel_key_commitment(key);
    constant_time_ascii_eq_ignore_case(expected.as_bytes(), commitment_hex.as_bytes())
}

/// Deterministic AES-256-GCM channel encryption (`nonce || ciphertext || tag`), useful for KATs.
pub fn encrypt_channel_message_with_key_and_nonce(
    message: &str,
    key: &[u8; CHANNEL_KEY_BYTES],
    nonce: &[u8; CHANNEL_GCM_NONCE_BYTES],
) -> Result<Vec<u8>, ChannelEncryptionError> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| ChannelEncryptionError::EncryptionFailed)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(nonce), message.as_bytes())
        .map_err(|_| ChannelEncryptionError::EncryptionFailed)?;
    let mut out = Vec::with_capacity(CHANNEL_GCM_NONCE_BYTES + ciphertext.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Encrypts a UTF-8 channel message with a fresh random 96-bit GCM nonce.
pub fn encrypt_channel_message_with_key(
    message: &str,
    key: &[u8; CHANNEL_KEY_BYTES],
) -> Result<Vec<u8>, ChannelEncryptionError> {
    let mut nonce = [0u8; CHANNEL_GCM_NONCE_BYTES];
    getrandom::getrandom(&mut nonce).map_err(|_| ChannelEncryptionError::RngFailure)?;
    encrypt_channel_message_with_key_and_nonce(message, key, &nonce)
}

/// Decrypts `nonce (12B) || ciphertext || tag (16B)` with `key` and validates UTF-8.
pub fn decrypt_channel_message_with_key(
    encrypted_data: &[u8],
    key: &[u8; CHANNEL_KEY_BYTES],
) -> Result<String, ChannelEncryptionError> {
    if !is_valid_channel_ciphertext_len(encrypted_data.len()) {
        return Err(ChannelEncryptionError::CiphertextTooShort);
    }
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| ChannelEncryptionError::DecryptionFailed)?;
    let nonce = Nonce::from_slice(&encrypted_data[..CHANNEL_GCM_NONCE_BYTES]);
    let plaintext = cipher
        .decrypt(nonce, &encrypted_data[CHANNEL_GCM_NONCE_BYTES..])
        .map_err(|_| ChannelEncryptionError::DecryptionFailed)?;
    String::from_utf8(plaintext).map_err(|_| ChannelEncryptionError::InvalidUtf8)
}

/// Encodes a JSON channel key-sharing packet (`{"channel", "password", "timestamp"}`).
pub fn create_channel_key_packet(password: &str, channel: &str, timestamp_ms: i64) -> Vec<u8> {
    serde_json::json!({
        "channel": channel,
        "password": password,
        "timestamp": timestamp_ms,
    })
    .to_string()
    .into_bytes()
}

/// Decodes a JSON channel key-sharing packet, returning `None` if malformed or missing fields.
pub fn process_channel_key_packet(data: &[u8]) -> Option<ChannelKeyPacket> {
    let text = std::str::from_utf8(data).ok()?;
    let value: Value = serde_json::from_str(text).ok()?;
    let obj = value.as_object()?;
    let channel = obj.get("channel")?.as_str()?.to_owned();
    let password = obj.get("password")?.as_str()?.to_owned();
    let timestamp_ms = obj
        .get("timestamp")
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)));
    Some(ChannelKeyPacket {
        channel,
        password,
        timestamp_ms,
    })
}

/// Zeroizing in-memory store for password-protected channel AES keys and passwords.
#[derive(Default)]
pub struct ChannelEncryptionStore {
    keys: HashMap<String, Zeroizing<[u8; CHANNEL_KEY_BYTES]>>,
    passwords: HashMap<String, Zeroizing<String>>,
}

impl ChannelEncryptionStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Derives and stores the AES-256 key and password for `channel`.
    /// Returns `false` if `password` is empty (matching Android/iOS behavior).
    pub fn set_channel_password(&mut self, password: &str, channel: &str) -> bool {
        let Ok(key) = derive_channel_key(password, channel) else {
            return false;
        };
        self.keys.insert(channel.to_owned(), key);
        self.passwords
            .insert(channel.to_owned(), Zeroizing::new(password.to_owned()));
        true
    }

    /// Removes and zeroizes stored key material and password for `channel`.
    pub fn remove_channel_password(&mut self, channel: &str) -> bool {
        let k = self.keys.remove(channel).is_some();
        let p = self.passwords.remove(channel).is_some();
        k || p
    }

    pub fn has_channel_key(&self, channel: &str) -> bool {
        self.keys.contains_key(channel)
    }

    pub fn get_channel_password(&self, channel: &str) -> Option<String> {
        self.passwords.get(channel).map(|p| p.as_str().to_owned())
    }

    pub fn encrypt_message(
        &self,
        message: &str,
        channel: &str,
    ) -> Result<Vec<u8>, ChannelEncryptionError> {
        let key = self
            .keys
            .get(channel)
            .ok_or(ChannelEncryptionError::MissingChannelKey)?;
        encrypt_channel_message_with_key(message, key)
    }

    pub fn decrypt_message(
        &self,
        encrypted_data: &[u8],
        channel: &str,
    ) -> Result<String, ChannelEncryptionError> {
        let key = self
            .keys
            .get(channel)
            .ok_or(ChannelEncryptionError::MissingChannelKey)?;
        decrypt_channel_message_with_key(encrypted_data, key)
    }

    pub fn calculate_key_commitment(&self, channel: &str) -> Option<String> {
        self.keys.get(channel).map(|k| channel_key_commitment(k))
    }

    pub fn verify_key_commitment(&self, channel: &str, commitment: &str) -> bool {
        self.keys
            .get(channel)
            .is_some_and(|k| verify_channel_key_commitment(k, commitment))
    }

    pub fn active_channels(&self) -> Vec<String> {
        let mut channels: Vec<String> = self.keys.keys().cloned().collect();
        bitchat_wire::compact_sort_unstable_by(&mut channels, String::cmp);
        channels
    }

    pub fn clear(&mut self) {
        self.keys.clear();
        self.passwords.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_hmac_sha256_matches_official_vectors() {
        let mut out32 = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut out32);
        assert_eq!(
            hex::encode(out32),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );

        pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut out32);
        assert_eq!(
            hex::encode(out32),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        pbkdf2_hmac_sha256(b"password", b"salt", 4096, &mut out32);
        assert_eq!(
            hex::encode(out32),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );

        // Multi-block (40 bytes) vector verifying block counter progression
        let mut out40 = [0u8; 40];
        pbkdf2_hmac_sha256(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            &mut out40,
        );
        assert_eq!(
            hex::encode(out40),
            "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9"
        );
    }

    #[test]
    fn channel_store_encrypt_decrypt_tamper_commitment_and_key_packet() {
        let mut store = ChannelEncryptionStore::new();
        assert!(!store.set_channel_password("", "#secret"));
        assert!(!store.has_channel_key("#secret"));

        assert!(store.set_channel_password("hunter2", "#secret"));
        assert!(store.has_channel_key("#secret"));
        assert_eq!(
            store.get_channel_password("#secret").as_deref(),
            Some("hunter2")
        );
        assert_eq!(store.active_channels(), vec!["#secret".to_owned()]);

        let commitment = store.calculate_key_commitment("#secret").unwrap();
        assert_eq!(commitment.len(), 64);
        assert!(store.verify_key_commitment("#secret", &commitment));
        assert!(store.verify_key_commitment("#secret", &commitment.to_ascii_uppercase()));
        assert!(!store.verify_key_commitment("#secret", &"0".repeat(64)));

        // Round-trip encrypt & decrypt
        let ciphertext = store.encrypt_message("hello mesh 🔒", "#secret").unwrap();
        assert_eq!(
            ciphertext.len(),
            CHANNEL_GCM_NONCE_BYTES + "hello mesh 🔒".len() + CHANNEL_GCM_TAG_BYTES
        );
        assert_eq!(
            store.decrypt_message(&ciphertext, "#secret").unwrap(),
            "hello mesh 🔒"
        );

        // Tampered ciphertext rejected
        let mut tampered = ciphertext.clone();
        tampered[CHANNEL_GCM_NONCE_BYTES] ^= 0x01;
        assert_eq!(
            store.decrypt_message(&tampered, "#secret"),
            Err(ChannelEncryptionError::DecryptionFailed)
        );

        // Short ciphertext rejected
        assert_eq!(
            store.decrypt_message(&ciphertext[..27], "#secret"),
            Err(ChannelEncryptionError::CiphertextTooShort)
        );

        // Wrong channel key fails auth
        assert!(store.set_channel_password("hunter2", "#other"));
        assert_eq!(
            store.decrypt_message(&ciphertext, "#other"),
            Err(ChannelEncryptionError::DecryptionFailed)
        );

        // Missing channel returns MissingChannelKey
        assert_eq!(
            store.encrypt_message("hi", "#missing"),
            Err(ChannelEncryptionError::MissingChannelKey)
        );

        // JSON key packet round-trip & malformed rejection
        let pkt = create_channel_key_packet("hunter2", "#secret", 1_700_000_000_000);
        assert_eq!(
            process_channel_key_packet(&pkt),
            Some(ChannelKeyPacket {
                channel: "#secret".into(),
                password: "hunter2".into(),
                timestamp_ms: Some(1_700_000_000_000),
            })
        );
        assert_eq!(
            process_channel_key_packet(br##"{"channel":"#only"}"##),
            None
        );
        assert_eq!(process_channel_key_packet(b"not json"), None);

        // Clear removes everything
        store.clear();
        assert!(store.active_channels().is_empty());
        assert!(!store.has_channel_key("#secret"));
    }
}
