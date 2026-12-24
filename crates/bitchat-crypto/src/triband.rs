//! Cryptographic primitives for Tri-Band Radio orchestration:
//! - UWB speed-of-light proximity verification symmetric 6-digit SAS (`"bitchat-uwb-sas-v1"`)
//! - P2P Wi-Fi bulk transfer receiver auth HMAC (`"bitchat-wifi-bulk-auth-v1"`)
//! - P2P Wi-Fi bulk transfer 32 KiB chunked ChaCha20-Poly1305 AEAD stream (`"BW1\0"`,
//!   `"bitchat-wifi-bulk-v1"`) with final SHA-256 verification
//!
//! Matches iOS `UWBRangingService.swift` and `TriBandRadioPayloads.swift` byte-for-byte.

use bitchat_wire::{
    WIFI_BULK_MAX_PAYLOAD_BYTES, WIFI_BULK_SHA256_BYTES, WIFI_BULK_TRANSFER_KEY_BYTES,
};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const UWB_SAS_DOMAIN: &[u8] = b"bitchat-uwb-sas-v1";
pub const WIFI_BULK_DEFAULT_CHUNK_SIZE: usize = 32 * 1024;
pub const WIFI_BULK_MAX_CHUNK_CIPHERTEXT_BYTES: usize = 128 * 1024;
pub const WIFI_BULK_RECEIVER_AUTH_TAG_BYTES: usize = 32;
pub const WIFI_BULK_FINAL_FLAG: u8 = 0x01;
pub const WIFI_BULK_NONCE_PREFIX: [u8; 4] = [0x42, 0x57, 0x31, 0x00]; // "BW1\0"
pub const WIFI_BULK_AAD_CONTEXT: &[u8] = b"bitchat-wifi-bulk-v1";
pub const WIFI_BULK_RECEIVER_AUTH_CONTEXT: &[u8] = b"bitchat-wifi-bulk-auth-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WiFiBulkCryptoError {
    #[error("invalid transfer key length")]
    InvalidKeyLength,
    #[error("invalid SHA-256 digest length")]
    InvalidDigestLength,
    #[error("empty payload")]
    EmptyPayload,
    #[error("payload exceeds maximum bulk size")]
    PayloadTooLarge,
    #[error("malformed Wi-Fi bulk stream frame")]
    MalformedFrame,
    #[error("chunk sequence mismatch")]
    SequenceMismatch,
    #[error("AEAD authentication failed")]
    AuthenticationFailed,
    #[error("final payload SHA-256 mismatch")]
    DigestMismatch,
}

/// Derives the symmetric, order-independent 6-digit Short Authentication String (`"XXX XXX"`)
/// bound to both Noise static fingerprints, both ephemeral nonces, and both UWB discovery tokens.
pub fn derive_uwb_short_auth_code(
    local_fingerprint: &str,
    remote_fingerprint: &str,
    local_nonce: &[u8],
    remote_nonce: &[u8],
    local_token_data: &[u8],
    remote_token_data: &[u8],
) -> String {
    let fp_a = local_fingerprint.to_ascii_lowercase();
    let fp_b = remote_fingerprint.to_ascii_lowercase();
    let (fp_lo, fp_hi) = if fp_a.as_bytes() <= fp_b.as_bytes() {
        (fp_a.as_bytes(), fp_b.as_bytes())
    } else {
        (fp_b.as_bytes(), fp_a.as_bytes())
    };
    let (nonce_lo, nonce_hi) = if local_nonce <= remote_nonce {
        (local_nonce, remote_nonce)
    } else {
        (remote_nonce, local_nonce)
    };
    let tok_hash_a: [u8; 32] = Sha256::digest(local_token_data).into();
    let tok_hash_b: [u8; 32] = Sha256::digest(remote_token_data).into();
    let (tok_lo, tok_hi) = if tok_hash_a <= tok_hash_b {
        (&tok_hash_a[..], &tok_hash_b[..])
    } else {
        (&tok_hash_b[..], &tok_hash_a[..])
    };

    let mut hasher = Sha256::new();
    hasher.update(UWB_SAS_DOMAIN);
    hasher.update([0x00]);
    hasher.update(fp_lo);
    hasher.update([0x00]);
    hasher.update(fp_hi);
    hasher.update([0x00]);
    hasher.update(nonce_lo);
    hasher.update(nonce_hi);
    hasher.update(tok_lo);
    hasher.update(tok_hi);
    let digest = hasher.finalize();
    let raw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let code = raw % 1_000_000;
    format!("{:03} {:03}", code / 1_000, code % 1_000)
}

/// Computes the 32-byte HMAC-SHA256 receiver auth proof proving possession of `transfer_key`.
pub fn wifi_bulk_receiver_auth_proof(
    transfer_key: &[u8; WIFI_BULK_TRANSFER_KEY_BYTES],
    transfer_id: &str,
    service_token: &str,
) -> [u8; WIFI_BULK_RECEIVER_AUTH_TAG_BYTES] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(transfer_key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(WIFI_BULK_RECEIVER_AUTH_CONTEXT);
    mac.update(&[0x00]);
    mac.update(transfer_id.as_bytes());
    mac.update(&[0x00]);
    mac.update(service_token.as_bytes());
    mac.finalize().into_bytes().into()
}

/// Constant-time verification of the 32-byte receiver auth proof.
pub fn wifi_bulk_verify_receiver_auth_proof(candidate: &[u8], expected: &[u8]) -> bool {
    if candidate.len() != WIFI_BULK_RECEIVER_AUTH_TAG_BYTES
        || expected.len() != WIFI_BULK_RECEIVER_AUTH_TAG_BYTES
    {
        return false;
    }
    bool::from(candidate.ct_eq(expected))
}

fn wifi_bulk_chunk_nonce(chunk_index: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..4].copy_from_slice(&WIFI_BULK_NONCE_PREFIX);
    out[4..12].copy_from_slice(&u64::from(chunk_index).to_be_bytes());
    out
}

fn wifi_bulk_chunk_aad(
    transfer_id: &str,
    payload_sha256: &[u8; WIFI_BULK_SHA256_BYTES],
    chunk_index: u32,
    flags: u8,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        WIFI_BULK_AAD_CONTEXT.len() + transfer_id.len() + WIFI_BULK_SHA256_BYTES + 5,
    );
    aad.extend_from_slice(WIFI_BULK_AAD_CONTEXT);
    aad.extend_from_slice(transfer_id.as_bytes());
    aad.extend_from_slice(payload_sha256);
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.push(flags);
    aad
}

/// Seals `payload` into length-delimited per-chunk ChaCha20-Poly1305 AEAD frames.
pub fn wifi_bulk_seal_stream(
    payload: &[u8],
    transfer_key: &[u8],
    transfer_id: &str,
    payload_sha256: &[u8],
    chunk_size: usize,
) -> Result<Vec<u8>, WiFiBulkCryptoError> {
    let key_arr: &[u8; WIFI_BULK_TRANSFER_KEY_BYTES] = transfer_key
        .try_into()
        .map_err(|_| WiFiBulkCryptoError::InvalidKeyLength)?;
    let sha_arr: &[u8; WIFI_BULK_SHA256_BYTES] = payload_sha256
        .try_into()
        .map_err(|_| WiFiBulkCryptoError::InvalidDigestLength)?;
    if payload.is_empty() {
        return Err(WiFiBulkCryptoError::EmptyPayload);
    }
    if payload.len() > WIFI_BULK_MAX_PAYLOAD_BYTES as usize {
        return Err(WiFiBulkCryptoError::PayloadTooLarge);
    }

    let cipher = ChaCha20Poly1305::new(key_arr.into());
    let effective_chunk = chunk_size.clamp(1024, WIFI_BULK_MAX_CHUNK_CIPHERTEXT_BYTES - 32);
    let mut stream = Vec::with_capacity(payload.len() + (payload.len() / effective_chunk + 1) * 32);

    let mut offset = 0usize;
    let mut chunk_index: u32 = 0;
    while offset < payload.len() {
        let end = (offset + effective_chunk).min(payload.len());
        let is_final = end == payload.len();
        let flags = if is_final { WIFI_BULK_FINAL_FLAG } else { 0 };
        let nonce_bytes = wifi_bulk_chunk_nonce(chunk_index);
        let aad = wifi_bulk_chunk_aad(transfer_id, sha_arr, chunk_index, flags);
        let ct_and_tag = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &payload[offset..end],
                    aad: &aad,
                },
            )
            .map_err(|_| WiFiBulkCryptoError::AuthenticationFailed)?;
        let body_len = (4 + 1 + ct_and_tag.len()) as u32;
        stream.extend_from_slice(&body_len.to_be_bytes());
        stream.extend_from_slice(&chunk_index.to_be_bytes());
        stream.push(flags);
        stream.extend_from_slice(&ct_and_tag);

        offset = end;
        chunk_index = chunk_index.wrapping_add(1);
    }
    Ok(stream)
}

/// Opens and authenticates a chunked ChaCha20-Poly1305 P2P Wi-Fi bulk stream, verifying
/// strict chunk sequence numbers, final flag, exact byte size, and SHA-256 digest.
pub fn wifi_bulk_open_stream(
    stream: &[u8],
    transfer_key: &[u8],
    transfer_id: &str,
    expected_sha256: &[u8],
    expected_size: usize,
) -> Result<Vec<u8>, WiFiBulkCryptoError> {
    let key_arr: &[u8; WIFI_BULK_TRANSFER_KEY_BYTES] = transfer_key
        .try_into()
        .map_err(|_| WiFiBulkCryptoError::InvalidKeyLength)?;
    let sha_arr: &[u8; WIFI_BULK_SHA256_BYTES] = expected_sha256
        .try_into()
        .map_err(|_| WiFiBulkCryptoError::InvalidDigestLength)?;
    if expected_size == 0 || expected_size > WIFI_BULK_MAX_PAYLOAD_BYTES as usize {
        return Err(WiFiBulkCryptoError::PayloadTooLarge);
    }

    let cipher = ChaCha20Poly1305::new(key_arr.into());
    let mut plaintext = Vec::with_capacity(expected_size.min(1024 * 1024));
    let mut offset = 0usize;
    let mut expected_index: u32 = 0;
    let mut saw_final = false;

    while offset < stream.len() {
        if saw_final || stream.len() - offset < 4 {
            return Err(WiFiBulkCryptoError::MalformedFrame);
        }
        let body_len = u32::from_be_bytes([
            stream[offset],
            stream[offset + 1],
            stream[offset + 2],
            stream[offset + 3],
        ]) as usize;
        offset += 4;
        if !(22..=WIFI_BULK_MAX_CHUNK_CIPHERTEXT_BYTES + 21).contains(&body_len)
            || stream.len() - offset < body_len
        {
            return Err(WiFiBulkCryptoError::MalformedFrame);
        }
        let chunk_index = u32::from_be_bytes([
            stream[offset],
            stream[offset + 1],
            stream[offset + 2],
            stream[offset + 3],
        ]);
        if chunk_index != expected_index {
            return Err(WiFiBulkCryptoError::SequenceMismatch);
        }
        let flags = stream[offset + 4];
        let ct_and_tag = &stream[offset + 5..offset + body_len];
        let nonce_bytes = wifi_bulk_chunk_nonce(chunk_index);
        let aad = wifi_bulk_chunk_aad(transfer_id, sha_arr, chunk_index, flags);
        let chunk = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ct_and_tag,
                    aad: &aad,
                },
            )
            .map_err(|_| WiFiBulkCryptoError::AuthenticationFailed)?;
        if plaintext.len() + chunk.len() > expected_size {
            return Err(WiFiBulkCryptoError::PayloadTooLarge);
        }
        plaintext.extend_from_slice(&chunk);
        if (flags & WIFI_BULK_FINAL_FLAG) != 0 {
            saw_final = true;
        }
        offset += body_len;
        expected_index = expected_index.wrapping_add(1);
    }

    if !saw_final || plaintext.len() != expected_size {
        return Err(WiFiBulkCryptoError::MalformedFrame);
    }
    let actual_digest: [u8; 32] = Sha256::digest(&plaintext).into();
    if !bool::from(actual_digest.ct_eq(sha_arr)) {
        return Err(WiFiBulkCryptoError::DigestMismatch);
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uwb_sas_is_order_independent_and_6_digits() {
        let sas_ab =
            derive_uwb_short_auth_code("aaaa", "bbbb", &[1u8; 16], &[2u8; 16], b"tokA", b"tokB");
        let sas_ba =
            derive_uwb_short_auth_code("BBBB", "AAAA", &[2u8; 16], &[1u8; 16], b"tokB", b"tokA");
        assert_eq!(sas_ab, sas_ba);
        assert_eq!(sas_ab.len(), 7);
        assert_eq!(&sas_ab[3..4], " ");
        // Token swap / MITM yields a different SAS
        let sas_mitm =
            derive_uwb_short_auth_code("aaaa", "cccc", &[1u8; 16], &[2u8; 16], b"tokA", b"tokB");
        assert_ne!(sas_ab, sas_mitm);
    }

    #[test]
    fn wifi_bulk_auth_and_chunked_stream_roundtrip_and_tamper_reject() {
        let key = [0x5Au8; 32];
        let proof = wifi_bulk_receiver_auth_proof(&key, "tx-9", "svc-tok");
        assert!(wifi_bulk_verify_receiver_auth_proof(&proof, &proof));
        let mut bad = proof;
        bad[0] ^= 0xFF;
        assert!(!wifi_bulk_verify_receiver_auth_proof(&bad, &proof));

        let payload = vec![0x33u8; 70_000];
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let sealed = wifi_bulk_seal_stream(
            &payload,
            &key,
            "tx-9",
            &digest,
            WIFI_BULK_DEFAULT_CHUNK_SIZE,
        )
        .unwrap();
        let opened = wifi_bulk_open_stream(&sealed, &key, "tx-9", &digest, payload.len()).unwrap();
        assert_eq!(opened, payload);

        // Wrong transfer ID fails AAD authentication
        assert_eq!(
            wifi_bulk_open_stream(&sealed, &key, "tx-other", &digest, payload.len()),
            Err(WiFiBulkCryptoError::AuthenticationFailed)
        );
    }
}
