//! Encrypted portable identity backups (`bitchat-backup-v2:` scrypt + ChaCha20-Poly1305 and
//! legacy `bitchat-backup-v1:` PBKDF2-HMAC-SHA256) and short-lived multi-device linking
//! (`bitchat://link?v=2...` with 120-bit Crockford Base32 pairing secret + HKDF-SHA256 +
//! ChaCha20-Poly1305), matching iOS `IdentityRecoveryKit.swift` and `DeviceLinkingService.swift`
//! byte-for-byte.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use k256::SecretKey as Secp256k1SecretKey;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::channel_encryption::pbkdf2_hmac_sha256;
use crate::keys::validate_x25519_public_key;
use crate::scrypt::{scrypt_derive_key, ScryptBackupParameters};

pub const BACKUP_WIRE_PREFIX_V1: &str = "bitchat-backup-v1:";
pub const BACKUP_WIRE_PREFIX_V2: &str = "bitchat-backup-v2:";
pub const BACKUP_FORMAT_VERSION_V1: u8 = 0x01;
pub const BACKUP_FORMAT_VERSION_V2: u8 = 0x02;
pub const BACKUP_KDF_ID_SCRYPT: u8 = 0x01;
pub const BACKUP_DEFAULT_V1_ITERATIONS: u32 = 600_000;
pub const BACKUP_MIN_V1_ITERATIONS: u32 = 10_000;
pub const BACKUP_MAX_V1_ITERATIONS: u32 = 2_000_000;
pub const BACKUP_MIN_PASSPHRASE_CHARS: usize = 8;
pub const BACKUP_MAX_ENCODED_UTF8_BYTES: usize = 512 * 1024;
pub const BACKUP_SALT_LEN: usize = 16;
pub const BACKUP_NONCE_LEN: usize = 12;
pub const BACKUP_TAG_LEN: usize = 16;

pub const DEVICE_LINK_SCHEME: &str = "bitchat";
pub const DEVICE_LINK_HOST: &str = "link";
pub const DEVICE_LINK_VERSION: &str = "2";
pub const DEVICE_LINK_OFFER_LIFETIME_SECS: i64 = 5 * 60;
pub const DEVICE_LINK_MAX_UTF8_BYTES: usize = 512 * 1024;
pub const DEVICE_LINK_PAIRING_SECRET_LEN: usize = 24;

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdentityBackupError {
    #[error("passphrase must be at least 8 characters")]
    PassphraseTooShort,
    #[error("invalid backup format or unsupported parameters")]
    InvalidBackupFormat,
    #[error("backup exceeds maximum allowed size")]
    PayloadTooLarge,
    #[error("incorrect passphrase or corrupted backup")]
    DecryptionFailed,
    #[error("backup contains invalid cryptographic keys")]
    CorruptedKeyMaterial,
    #[error("invalid device link code")]
    InvalidLinkCode,
    #[error("device link code has expired")]
    LinkExpired,
    #[error("incorrect pairing code")]
    WrongPairingCode,
    #[error("system CSPRNG failure")]
    RandomGenerationFailed,
}

/// Decoded portable identity backup bundle.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenedIdentityBackup {
    pub format_version: u8,
    pub plaintext_json: Vec<u8>,
}

impl std::fmt::Debug for OpenedIdentityBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedIdentityBackup")
            .field("format_version", &self.format_version)
            .field("plaintext_json", &"<redacted>")
            .finish()
    }
}

/// Decoded device-linking bundle (`bitchat://link?v=2...`).
#[derive(Clone, PartialEq, Eq)]
pub struct OpenedDeviceLink {
    pub expires_at_epoch: i64,
    pub envelope_json: Vec<u8>,
}

impl std::fmt::Debug for OpenedDeviceLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedDeviceLink")
            .field("expires_at_epoch", &self.expires_at_epoch)
            .field("envelope_json", &"<redacted>")
            .finish()
    }
}

/// Validates raw cryptographic identity keys carried inside a portable backup or link bundle:
/// - `noise_static_private_key`: 32 bytes, non-zero, derives a non-blacklisted X25519 public key
/// - `ed25519_signing_private_key`: 32 bytes, non-zero
/// - `nostr_private_key`: 32 bytes, valid secp256k1 scalar (`1 <= k < n`)
/// - `nostr_device_seed`: if present, 32 bytes
pub fn validate_identity_key_material(
    noise_static_private_key: &[u8],
    ed25519_signing_private_key: &[u8],
    nostr_private_key: &[u8],
    nostr_device_seed: Option<&[u8]>,
) -> Result<(), IdentityBackupError> {
    if noise_static_private_key.len() != 32
        || ed25519_signing_private_key.len() != 32
        || nostr_private_key.len() != 32
    {
        return Err(IdentityBackupError::CorruptedKeyMaterial);
    }
    if noise_static_private_key.iter().all(|&b| b == 0)
        || ed25519_signing_private_key.iter().all(|&b| b == 0)
    {
        return Err(IdentityBackupError::CorruptedKeyMaterial);
    }
    let noise_arr = Zeroizing::new(
        <[u8; 32]>::try_from(noise_static_private_key)
            .map_err(|_| IdentityBackupError::CorruptedKeyMaterial)?,
    );
    let noise_secret = x25519_dalek::StaticSecret::from(*noise_arr);
    let noise_pub = x25519_dalek::PublicKey::from(&noise_secret);
    if !validate_x25519_public_key(noise_pub.as_bytes()) {
        return Err(IdentityBackupError::CorruptedKeyMaterial);
    }
    // Validate Ed25519 signing seed can construct a SigningKey.
    let ed_arr = Zeroizing::new(
        <[u8; 32]>::try_from(ed25519_signing_private_key)
            .map_err(|_| IdentityBackupError::CorruptedKeyMaterial)?,
    );
    let _signing = ed25519_dalek::SigningKey::from_bytes(&ed_arr);
    // Validate secp256k1 Nostr private key scalar range [1, n-1].
    if Secp256k1SecretKey::from_slice(nostr_private_key).is_err() {
        return Err(IdentityBackupError::CorruptedKeyMaterial);
    }
    if let Some(seed) = nostr_device_seed {
        if seed.len() != 32 {
            return Err(IdentityBackupError::CorruptedKeyMaterial);
        }
    }
    Ok(())
}

/// Validates key fields inside an iOS/Android `IdentityBackupPayload` JSON document
/// (Base64-encoded `noiseStaticPrivateKey`, `ed25519SigningPrivateKey`, `nostrPrivateKey`,
/// optional `nostrDeviceSeed`).
pub fn validate_identity_backup_json(json_bytes: &[u8]) -> Result<(), IdentityBackupError> {
    let val: serde_json::Value = serde_json::from_slice(json_bytes)
        .map_err(|_| IdentityBackupError::CorruptedKeyMaterial)?;
    let obj = val
        .as_object()
        .ok_or(IdentityBackupError::CorruptedKeyMaterial)?;

    let decode_b64 = |field: &str| -> Result<Zeroizing<Vec<u8>>, IdentityBackupError> {
        let s = obj
            .get(field)
            .and_then(|v| v.as_str())
            .ok_or(IdentityBackupError::CorruptedKeyMaterial)?;
        STANDARD
            .decode(s)
            .map(Zeroizing::new)
            .map_err(|_| IdentityBackupError::CorruptedKeyMaterial)
    };

    let noise = decode_b64("noiseStaticPrivateKey")?;
    let ed = decode_b64("ed25519SigningPrivateKey")?;
    let nostr = decode_b64("nostrPrivateKey")?;
    let seed = match obj.get("nostrDeviceSeed") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(Zeroizing::new(
            STANDARD
                .decode(s)
                .map_err(|_| IdentityBackupError::CorruptedKeyMaterial)?,
        )),
        Some(_) => return Err(IdentityBackupError::CorruptedKeyMaterial),
    };
    validate_identity_key_material(&noise, &ed, &nostr, seed.as_deref().map(Vec::as_slice))?;
    if let Some(prekeys_val) = obj.get("prekeysV1") {
        if !prekeys_val.is_null() {
            validate_backup_prekeys_v1(prekeys_val)?;
        }
    }
    Ok(())
}

const BACKUP_PREKEYS_MAX_BYTES: usize = 65_536;
const BACKUP_PREKEYS_MAX_RECORDS: usize = 256;

fn validate_backup_prekeys_v1(val: &serde_json::Value) -> Result<(), IdentityBackupError> {
    let owned_obj;
    let obj = match val {
        serde_json::Value::Object(map) => map,
        serde_json::Value::String(b64) => {
            if b64.len() > BACKUP_PREKEYS_MAX_BYTES * 2 {
                return Err(IdentityBackupError::CorruptedKeyMaterial);
            }
            let raw = Zeroizing::new(
                STANDARD
                    .decode(b64)
                    .map_err(|_| IdentityBackupError::CorruptedKeyMaterial)?,
            );
            if raw.len() > BACKUP_PREKEYS_MAX_BYTES {
                return Err(IdentityBackupError::CorruptedKeyMaterial);
            }
            let parsed: serde_json::Value = serde_json::from_slice(&raw)
                .map_err(|_| IdentityBackupError::CorruptedKeyMaterial)?;
            owned_obj = parsed
                .as_object()
                .cloned()
                .ok_or(IdentityBackupError::CorruptedKeyMaterial)?;
            &owned_obj
        }
        _ => return Err(IdentityBackupError::CorruptedKeyMaterial),
    };

    let records = obj
        .get("records")
        .and_then(|v| v.as_array())
        .ok_or(IdentityBackupError::CorruptedKeyMaterial)?;
    if records.len() > BACKUP_PREKEYS_MAX_RECORDS {
        return Err(IdentityBackupError::CorruptedKeyMaterial);
    }
    let mut seen_ids = std::collections::HashSet::with_capacity(records.len());
    for rec in records {
        let rec_obj = rec
            .as_object()
            .ok_or(IdentityBackupError::CorruptedKeyMaterial)?;
        let id = rec_obj
            .get("id")
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .ok_or(IdentityBackupError::CorruptedKeyMaterial)?;
        if !seen_ids.insert(id) {
            return Err(IdentityBackupError::CorruptedKeyMaterial);
        }
        let priv_b64 = rec_obj
            .get("privateKey")
            .and_then(|v| v.as_str())
            .ok_or(IdentityBackupError::CorruptedKeyMaterial)?;
        let priv_bytes = STANDARD
            .decode(priv_b64)
            .map_err(|_| IdentityBackupError::CorruptedKeyMaterial)?;
        let priv_arr: [u8; 32] = priv_bytes
            .try_into()
            .map_err(|_| IdentityBackupError::CorruptedKeyMaterial)?;
        if priv_arr == [0u8; 32] {
            return Err(IdentityBackupError::CorruptedKeyMaterial);
        }
        let secret = x25519_dalek::StaticSecret::from(priv_arr);
        let pub_key = x25519_dalek::PublicKey::from(&secret);
        if !validate_x25519_public_key(pub_key.as_bytes()) {
            return Err(IdentityBackupError::CorruptedKeyMaterial);
        }
    }
    Ok(())
}

fn backup_aad_v2(salt: &[u8; BACKUP_SALT_LEN], params: ScryptBackupParameters) -> Vec<u8> {
    let mut aad = Vec::with_capacity(17 + 6 + 16 + 12);
    aad.extend_from_slice(b"bitchat-backup-v2");
    aad.extend_from_slice(b"scrypt");
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&params.cost_n.to_be_bytes());
    aad.extend_from_slice(&params.block_size_r.to_be_bytes());
    aad.extend_from_slice(&params.parallelization_p.to_be_bytes());
    aad
}

fn backup_aad_v1(salt: &[u8; BACKUP_SALT_LEN], iterations: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(17 + 16 + 4);
    aad.extend_from_slice(b"bitchat-backup-v1");
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&iterations.to_be_bytes());
    aad
}

/// Seals `plaintext_json` into a `bitchat-backup-v2:` string using `scrypt` + ChaCha20-Poly1305.
pub fn seal_identity_backup_v2(
    plaintext_json: &[u8],
    passphrase: &str,
    params: ScryptBackupParameters,
) -> Result<String, IdentityBackupError> {
    let mut salt = [0u8; BACKUP_SALT_LEN];
    let mut nonce = [0u8; BACKUP_NONCE_LEN];
    getrandom::getrandom(&mut salt).map_err(|_| IdentityBackupError::RandomGenerationFailed)?;
    getrandom::getrandom(&mut nonce).map_err(|_| IdentityBackupError::RandomGenerationFailed)?;
    seal_identity_backup_v2_deterministic(plaintext_json, passphrase, params, salt, nonce)
}

/// Deterministic helper (and test entry point) for `bitchat-backup-v2:`.
pub fn seal_identity_backup_v2_deterministic(
    plaintext_json: &[u8],
    passphrase: &str,
    params: ScryptBackupParameters,
    salt: [u8; BACKUP_SALT_LEN],
    nonce: [u8; BACKUP_NONCE_LEN],
) -> Result<String, IdentityBackupError> {
    if passphrase.chars().count() < BACKUP_MIN_PASSPHRASE_CHARS {
        return Err(IdentityBackupError::PassphraseTooShort);
    }
    if !params.is_valid_for_backup() {
        return Err(IdentityBackupError::InvalidBackupFormat);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt_derive_key(
        passphrase.as_bytes(),
        &salt,
        params.cost_n,
        params.block_size_r,
        params.parallelization_p,
        &mut *key,
    )
    .map_err(|_| IdentityBackupError::InvalidBackupFormat)?;

    let aad = backup_aad_v2(&salt, params);
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let ct_and_tag = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext_json,
                aad: &aad,
            },
        )
        .map_err(|_| IdentityBackupError::DecryptionFailed)?;

    let mut blob = Vec::with_capacity(2 + 16 + 12 + 12 + ct_and_tag.len());
    blob.push(BACKUP_FORMAT_VERSION_V2);
    blob.push(BACKUP_KDF_ID_SCRYPT);
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&params.cost_n.to_be_bytes());
    blob.extend_from_slice(&params.block_size_r.to_be_bytes());
    blob.extend_from_slice(&params.parallelization_p.to_be_bytes());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct_and_tag);

    let encoded = format!("{}{}", BACKUP_WIRE_PREFIX_V2, URL_SAFE_NO_PAD.encode(&blob));
    if encoded.len() > BACKUP_MAX_ENCODED_UTF8_BYTES {
        return Err(IdentityBackupError::PayloadTooLarge);
    }
    Ok(encoded)
}

/// Deterministic legacy `bitchat-backup-v1:` sealer (PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305)
/// provided for legacy interoperability and golden tests.
pub fn seal_identity_backup_v1_deterministic(
    plaintext_json: &[u8],
    passphrase: &str,
    iterations: u32,
    salt: [u8; BACKUP_SALT_LEN],
    nonce: [u8; BACKUP_NONCE_LEN],
) -> Result<String, IdentityBackupError> {
    if passphrase.chars().count() < BACKUP_MIN_PASSPHRASE_CHARS {
        return Err(IdentityBackupError::PassphraseTooShort);
    }
    if !(BACKUP_MIN_V1_ITERATIONS..=BACKUP_MAX_V1_ITERATIONS).contains(&iterations) {
        return Err(IdentityBackupError::InvalidBackupFormat);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, iterations, &mut *key);
    let aad = backup_aad_v1(&salt, iterations);
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let ct_and_tag = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext_json,
                aad: &aad,
            },
        )
        .map_err(|_| IdentityBackupError::DecryptionFailed)?;

    let mut blob = Vec::with_capacity(1 + 16 + 4 + 12 + ct_and_tag.len());
    blob.push(BACKUP_FORMAT_VERSION_V1);
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&iterations.to_be_bytes());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct_and_tag);

    let encoded = format!("{}{}", BACKUP_WIRE_PREFIX_V1, URL_SAFE_NO_PAD.encode(&blob));
    if encoded.len() > BACKUP_MAX_ENCODED_UTF8_BYTES {
        return Err(IdentityBackupError::PayloadTooLarge);
    }
    Ok(encoded)
}

/// Decrypts either a `bitchat-backup-v2:` (scrypt) or legacy `bitchat-backup-v1:` (PBKDF2)
/// portable backup string, enforcing size and KDF DoS bounds before allocation or derivation.
pub fn open_identity_backup(
    encoded: &str,
    passphrase: &str,
) -> Result<OpenedIdentityBackup, IdentityBackupError> {
    if encoded.len() > BACKUP_MAX_ENCODED_UTF8_BYTES {
        return Err(IdentityBackupError::InvalidBackupFormat);
    }
    if passphrase.is_empty() {
        return Err(IdentityBackupError::PassphraseTooShort);
    }
    let trimmed = encoded.trim();
    if let Some(body) = trimmed.strip_prefix(BACKUP_WIRE_PREFIX_V2) {
        let raw =
            decode_base64url_flexible(body).ok_or(IdentityBackupError::InvalidBackupFormat)?;
        // Minimum header: version(1) + kdfID(1) + salt(16) + N(4) + r(4) + p(4) + nonce(12) + tag(16) = 58
        if raw.len() < 58 || raw[0] != BACKUP_FORMAT_VERSION_V2 || raw[1] != BACKUP_KDF_ID_SCRYPT {
            return Err(IdentityBackupError::InvalidBackupFormat);
        }
        let salt: [u8; 16] = raw[2..18]
            .try_into()
            .map_err(|_| IdentityBackupError::InvalidBackupFormat)?;
        let params = ScryptBackupParameters {
            cost_n: u32::from_be_bytes([raw[18], raw[19], raw[20], raw[21]]),
            block_size_r: u32::from_be_bytes([raw[22], raw[23], raw[24], raw[25]]),
            parallelization_p: u32::from_be_bytes([raw[26], raw[27], raw[28], raw[29]]),
        };
        if !params.is_valid_for_backup() {
            return Err(IdentityBackupError::InvalidBackupFormat);
        }
        let nonce = &raw[30..42];
        let ct_and_tag = &raw[42..];
        let mut key = Zeroizing::new([0u8; 32]);
        scrypt_derive_key(
            passphrase.as_bytes(),
            &salt,
            params.cost_n,
            params.block_size_r,
            params.parallelization_p,
            &mut *key,
        )
        .map_err(|_| IdentityBackupError::InvalidBackupFormat)?;
        let aad = backup_aad_v2(&salt, params);
        let cipher = ChaCha20Poly1305::new((&*key).into());
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ct_and_tag,
                    aad: &aad,
                },
            )
            .map_err(|_| IdentityBackupError::DecryptionFailed)?;
        return Ok(OpenedIdentityBackup {
            format_version: BACKUP_FORMAT_VERSION_V2,
            plaintext_json: plaintext,
        });
    }

    if let Some(body) = trimmed.strip_prefix(BACKUP_WIRE_PREFIX_V1) {
        let raw =
            decode_base64url_flexible(body).ok_or(IdentityBackupError::InvalidBackupFormat)?;
        // Minimum header: version(1) + salt(16) + iterations(4) + nonce(12) + tag(16) = 49
        if raw.len() < 49 || raw[0] != BACKUP_FORMAT_VERSION_V1 {
            return Err(IdentityBackupError::InvalidBackupFormat);
        }
        let salt: [u8; 16] = raw[1..17]
            .try_into()
            .map_err(|_| IdentityBackupError::InvalidBackupFormat)?;
        let iterations = u32::from_be_bytes([raw[17], raw[18], raw[19], raw[20]]);
        if !(BACKUP_MIN_V1_ITERATIONS..=BACKUP_MAX_V1_ITERATIONS).contains(&iterations) {
            return Err(IdentityBackupError::InvalidBackupFormat);
        }
        let nonce = &raw[21..33];
        let ct_and_tag = &raw[33..];
        let mut key = Zeroizing::new([0u8; 32]);
        pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, iterations, &mut *key);
        let aad = backup_aad_v1(&salt, iterations);
        let cipher = ChaCha20Poly1305::new((&*key).into());
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ct_and_tag,
                    aad: &aad,
                },
            )
            .map_err(|_| IdentityBackupError::DecryptionFailed)?;
        return Ok(OpenedIdentityBackup {
            format_version: BACKUP_FORMAT_VERSION_V1,
            plaintext_json: plaintext,
        });
    }

    Err(IdentityBackupError::InvalidBackupFormat)
}

// ---------------------------------------------------------------------------
// Device Linking (`bitchat://link?v=2...`, 120-bit Crockford Base32 secret)
// ---------------------------------------------------------------------------

/// Encodes 15 random bytes (120 bits) into a 24-character Crockford Base32 pairing code
/// formatted as `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.
pub fn format_pairing_secret_from_bytes(random_bytes: &[u8; 15]) -> String {
    let mut chars = Vec::with_capacity(DEVICE_LINK_PAIRING_SECRET_LEN);
    let mut buffer: u32 = 0;
    let mut bits_in_buffer: u32 = 0;
    for &byte in random_bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits_in_buffer += 8;
        while bits_in_buffer >= 5 {
            bits_in_buffer -= 5;
            let idx = ((buffer >> bits_in_buffer) & 0x1F) as usize;
            chars.push(CROCKFORD_ALPHABET[idx] as char);
        }
    }
    let mut out = String::with_capacity(29);
    for (i, ch) in chars.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(*ch);
    }
    out
}

/// Generates a fresh 120-bit CSPRNG Crockford Base32 pairing secret (`XXXX-XXXX-...`).
pub fn generate_pairing_secret() -> Result<String, IdentityBackupError> {
    let mut bytes = [0u8; 15];
    getrandom::getrandom(&mut bytes).map_err(|_| IdentityBackupError::RandomGenerationFailed)?;
    Ok(format_pairing_secret_from_bytes(&bytes))
}

/// Uppercases a pairing secret and strips dashes, spaces, and non-alphanumeric separators.
pub fn normalize_pairing_secret(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Derives the 32-byte ChaCha20-Poly1305 key for `bitchat://link?v=2` via HKDF-SHA256:
/// `HKDF-SHA256(ikm: normalized_secret, salt: salt16, info: "bitchat-device-link-v2:<expires>")`.
pub fn derive_device_link_key(
    normalized_secret: &str,
    salt: &[u8; 16],
    expires_at_epoch: i64,
) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), normalized_secret.as_bytes());
    let info = format!("bitchat-device-link-v2:{expires_at_epoch}");
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), &mut *key)
        .expect("32-byte HKDF-SHA256 output is always valid");
    key
}

/// Builds the AAD for `bitchat://link?v=2`:
/// `"bitchat-device-link-v2" || salt16 || expires_at_epoch(i64BE)`.
pub fn device_link_aad(salt: &[u8; 16], expires_at_epoch: i64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(22 + 16 + 8);
    aad.extend_from_slice(b"bitchat-device-link-v2");
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&expires_at_epoch.to_be_bytes());
    aad
}

/// Seals a `LinkEnvelope` JSON payload into a `bitchat://link?v=2&e=...&s=...&d=...` URI.
pub fn seal_device_link_v2(
    envelope_json: &[u8],
    pairing_secret: &str,
    expires_at_epoch: i64,
) -> Result<String, IdentityBackupError> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut salt).map_err(|_| IdentityBackupError::RandomGenerationFailed)?;
    getrandom::getrandom(&mut nonce).map_err(|_| IdentityBackupError::RandomGenerationFailed)?;
    seal_device_link_v2_deterministic(envelope_json, pairing_secret, expires_at_epoch, salt, nonce)
}

/// Deterministic helper (and test entry point) for `bitchat://link?v=2` sealing.
pub fn seal_device_link_v2_deterministic(
    envelope_json: &[u8],
    pairing_secret: &str,
    expires_at_epoch: i64,
    salt: [u8; 16],
    nonce: [u8; 12],
) -> Result<String, IdentityBackupError> {
    let normalized = Zeroizing::new(normalize_pairing_secret(pairing_secret));
    if normalized.len() != DEVICE_LINK_PAIRING_SECRET_LEN {
        return Err(IdentityBackupError::WrongPairingCode);
    }
    let key = derive_device_link_key(&normalized, &salt, expires_at_epoch);
    let aad = device_link_aad(&salt, expires_at_epoch);
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let ct_and_tag = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: envelope_json,
                aad: &aad,
            },
        )
        .map_err(|_| IdentityBackupError::InvalidLinkCode)?;
    let mut combined = Vec::with_capacity(12 + ct_and_tag.len());
    combined.extend_from_slice(&nonce);
    combined.extend_from_slice(&ct_and_tag);

    let url = format!(
        "{}://{}?v={}&e={}&s={}&d={}",
        DEVICE_LINK_SCHEME,
        DEVICE_LINK_HOST,
        DEVICE_LINK_VERSION,
        expires_at_epoch,
        URL_SAFE_NO_PAD.encode(salt),
        URL_SAFE_NO_PAD.encode(&combined),
    );
    if url.len() > DEVICE_LINK_MAX_UTF8_BYTES {
        return Err(IdentityBackupError::PayloadTooLarge);
    }
    Ok(url)
}

/// Opens and authenticates a `bitchat://link?v=2...` URI against `pairing_secret` and `now_epoch`.
pub fn open_device_link_v2(
    raw_code: &str,
    pairing_secret: &str,
    now_epoch: i64,
) -> Result<OpenedDeviceLink, IdentityBackupError> {
    if raw_code.len() > DEVICE_LINK_MAX_UTF8_BYTES {
        return Err(IdentityBackupError::InvalidLinkCode);
    }
    let trimmed = raw_code.trim();
    let (scheme_host, query) = trimmed
        .split_once('?')
        .ok_or(IdentityBackupError::InvalidLinkCode)?;
    let (scheme, host) = scheme_host
        .split_once("://")
        .ok_or(IdentityBackupError::InvalidLinkCode)?;
    if !scheme.eq_ignore_ascii_case(DEVICE_LINK_SCHEME)
        || !host.eq_ignore_ascii_case(DEVICE_LINK_HOST)
    {
        return Err(IdentityBackupError::InvalidLinkCode);
    }

    let mut v: Option<&str> = None;
    let mut e: Option<&str> = None;
    let mut s: Option<&str> = None;
    let mut d: Option<&str> = None;
    for pair in query.split('&') {
        if let Some((k, val)) = pair.split_once('=') {
            match k {
                "v" if v.is_none() => v = Some(val),
                "e" if e.is_none() => e = Some(val),
                "s" if s.is_none() => s = Some(val),
                "d" if d.is_none() => d = Some(val),
                _ => {}
            }
        }
    }
    if v != Some(DEVICE_LINK_VERSION) {
        return Err(IdentityBackupError::InvalidLinkCode);
    }
    let expires_at_epoch: i64 = e
        .ok_or(IdentityBackupError::InvalidLinkCode)?
        .parse()
        .map_err(|_| IdentityBackupError::InvalidLinkCode)?;
    let salt_vec = decode_base64url_flexible(s.ok_or(IdentityBackupError::InvalidLinkCode)?)
        .ok_or(IdentityBackupError::InvalidLinkCode)?;
    let salt: [u8; 16] = salt_vec
        .try_into()
        .map_err(|_| IdentityBackupError::InvalidLinkCode)?;
    let combined = decode_base64url_flexible(d.ok_or(IdentityBackupError::InvalidLinkCode)?)
        .ok_or(IdentityBackupError::InvalidLinkCode)?;
    if combined.len() < BACKUP_NONCE_LEN + BACKUP_TAG_LEN {
        return Err(IdentityBackupError::InvalidLinkCode);
    }
    if now_epoch > expires_at_epoch {
        return Err(IdentityBackupError::LinkExpired);
    }

    let normalized = Zeroizing::new(normalize_pairing_secret(pairing_secret));
    if normalized.len() != DEVICE_LINK_PAIRING_SECRET_LEN {
        return Err(IdentityBackupError::WrongPairingCode);
    }
    let key = derive_device_link_key(&normalized, &salt, expires_at_epoch);
    let aad = device_link_aad(&salt, expires_at_epoch);
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let mut plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&combined[..12]),
                Payload {
                    msg: &combined[12..],
                    aad: &aad,
                },
            )
            .map_err(|_| IdentityBackupError::WrongPairingCode)?,
    );

    // If the decrypted JSON envelope includes an `expiresAtEpoch` field, enforce exact binding
    // against the URL parameter `e` (matching iOS `DeviceLinkingService.openLinkCode`).
    if let Ok(serde_json::Value::Object(map)) =
        serde_json::from_slice::<serde_json::Value>(&plaintext)
    {
        if let Some(env_exp) = map.get("expiresAtEpoch").and_then(|v| v.as_i64()) {
            if env_exp != expires_at_epoch {
                return Err(IdentityBackupError::InvalidLinkCode);
            }
        }
    }

    Ok(OpenedDeviceLink {
        expires_at_epoch,
        envelope_json: std::mem::take(&mut *plaintext),
    })
}

fn decode_base64url_flexible(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim_end_matches('=');
    URL_SAFE_NO_PAD.decode(trimmed).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_v2_and_v1_roundtrip_tamper_and_wrong_passphrase() {
        let params = ScryptBackupParameters {
            cost_n: 1_024,
            block_size_r: 8,
            parallelization_p: 1,
        };
        let payload = br#"{"version":1,"nickname":"alice"}"#;
        let salt = [0x42u8; 16];
        let nonce = [0x11u8; 12];

        // Short passphrase rejected
        assert_eq!(
            seal_identity_backup_v2_deterministic(payload, "short", params, salt, nonce),
            Err(IdentityBackupError::PassphraseTooShort)
        );

        let sealed_v2 = seal_identity_backup_v2_deterministic(
            payload,
            "correct-horse-battery",
            params,
            salt,
            nonce,
        )
        .unwrap();
        assert!(sealed_v2.starts_with(BACKUP_WIRE_PREFIX_V2));

        let opened = open_identity_backup(&sealed_v2, "correct-horse-battery").unwrap();
        assert_eq!(opened.format_version, BACKUP_FORMAT_VERSION_V2);
        assert_eq!(opened.plaintext_json, payload);

        // Wrong passphrase fails closed
        assert_eq!(
            open_identity_backup(&sealed_v2, "wrong-passphrase-123"),
            Err(IdentityBackupError::DecryptionFailed)
        );

        // Tampered base64 fails
        let mut tampered = sealed_v2.clone().into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let tampered_str = String::from_utf8(tampered).unwrap();
        assert!(open_identity_backup(&tampered_str, "correct-horse-battery").is_err());

        // Legacy v1 roundtrip
        let sealed_v1 = seal_identity_backup_v1_deterministic(
            payload,
            "correct-horse-battery",
            10_000,
            salt,
            nonce,
        )
        .unwrap();
        assert!(sealed_v1.starts_with(BACKUP_WIRE_PREFIX_V1));
        let opened_v1 = open_identity_backup(&sealed_v1, "correct-horse-battery").unwrap();
        assert_eq!(opened_v1.format_version, BACKUP_FORMAT_VERSION_V1);
        assert_eq!(opened_v1.plaintext_json, payload);
    }

    #[test]
    fn key_material_validation_rejects_zero_and_invalid_scalars() {
        let noise = [0x11u8; 32];
        let ed = [0x22u8; 32];
        let nostr = [0x33u8; 32];
        assert!(validate_identity_key_material(&noise, &ed, &nostr, None).is_ok());
        assert!(validate_identity_key_material(&[0u8; 32], &ed, &nostr, None).is_err());
        assert!(validate_identity_key_material(&noise, &[0u8; 32], &nostr, None).is_err());
        assert!(validate_identity_key_material(&noise, &ed, &[0u8; 32], None).is_err());
        assert!(validate_identity_key_material(&noise, &ed, &[0xFFu8; 32], None).is_err());
        assert!(validate_identity_key_material(&noise, &ed, &nostr, Some(&[1u8; 16])).is_err());
        assert!(validate_identity_key_material(&noise, &ed, &nostr, Some(&[1u8; 32])).is_ok());

        let json = format!(
            r#"{{"noiseStaticPrivateKey":"{}","ed25519SigningPrivateKey":"{}","nostrPrivateKey":"{}"}}"#,
            STANDARD.encode(noise),
            STANDARD.encode(ed),
            STANDARD.encode(nostr)
        );
        assert!(validate_identity_backup_json(json.as_bytes()).is_ok());
    }

    #[test]
    fn device_link_v2_roundtrip_expiry_and_pin_binding() {
        let secret = format_pairing_secret_from_bytes(&[
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x32, 0x54, 0x76, 0x98, 0xBA,
            0xDC,
        ]);
        assert_eq!(secret.len(), 29);
        assert_eq!(normalize_pairing_secret(&secret).len(), 24);
        assert_eq!(
            normalize_pairing_secret(&secret.to_lowercase().replace('-', " ")),
            normalize_pairing_secret(&secret)
        );

        let exp = 1_750_000_300i64;
        let env = format!(r#"{{"sourceDeviceID":"d1","expiresAtEpoch":{exp}}}"#);
        let url = seal_device_link_v2_deterministic(
            env.as_bytes(),
            &secret,
            exp,
            [0x55u8; 16],
            [0x66u8; 12],
        )
        .unwrap();
        assert!(url.starts_with("bitchat://link?v=2&"));

        let opened = open_device_link_v2(&url, &secret, exp - 10).unwrap();
        assert_eq!(opened.expires_at_epoch, exp);
        assert_eq!(opened.envelope_json, env.as_bytes());

        // Expired rejects
        assert_eq!(
            open_device_link_v2(&url, &secret, exp + 1),
            Err(IdentityBackupError::LinkExpired)
        );
        // Wrong pairing code rejects
        let wrong_secret = format_pairing_secret_from_bytes(&[0xAAu8; 15]);
        assert_eq!(
            open_device_link_v2(&url, &wrong_secret, exp - 10),
            Err(IdentityBackupError::WrongPairingCode)
        );
        // Tampered expiry in URL fails AEAD/AAD check
        let tampered_url = url.replace(&exp.to_string(), &(exp + 60).to_string());
        assert_eq!(
            open_device_link_v2(&tampered_url, &secret, exp - 10),
            Err(IdentityBackupError::WrongPairingCode)
        );
    }
}
