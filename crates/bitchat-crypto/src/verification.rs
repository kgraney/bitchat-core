//! Cross-platform QR verification and Noise challenge-response protocol.
//!
//! Wire-compatible with both iOS (`VerificationService.swift`) and Android
//! (`VerificationService.kt`).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::error::CryptoError;
use crate::keys::{
    ed25519_derive_public_key, ed25519_sign, ed25519_verify, is_qr_timestamp_fresh, random_bytes,
};

/// Domain separation prefix for signed verification QR codes.
pub const VERIFICATION_QR_CONTEXT: &str = "bitchat-verify-v1";
/// Domain separation prefix for signed verification challenge responses.
pub const VERIFICATION_RESPONSE_CONTEXT: &str = "bitchat-verify-resp-v1";
/// Current verification QR schema version.
pub const VERIFICATION_QR_VERSION: u32 = 1;
/// Length of random QR nonce in bytes (16 bytes -> 22 base64url chars).
pub const VERIFICATION_NONCE_BYTES: usize = 16;

const TLV_NOISE_KEY: u8 = 0x01;
const TLV_NONCE: u8 = 0x02;
const TLV_SIGNATURE: u8 = 0x03;

/// Parsed or constructed `bitchat://verify?...` QR payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationQr {
    pub v: u32,
    pub noise_key_hex: String,
    pub sign_key_hex: String,
    pub npub: Option<String>,
    pub nickname: String,
    pub ts: i64,
    pub nonce_b64: String,
    pub sig_hex: String,
}

/// Decoded verification challenge TLV payload (body inside `NoisePayloadType::VerifyChallenge`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyChallenge {
    pub noise_key_hex: String,
    pub nonce_a: Vec<u8>,
}

/// Decoded verification response TLV payload (body inside `NoisePayloadType::VerifyResponse`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyResponse {
    pub noise_key_hex: String,
    pub nonce_a: Vec<u8>,
    pub signature: Vec<u8>,
}

fn append_len_prefixed_field(out: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    let len = bytes.len().min(255);
    out.push(len as u8);
    out.extend_from_slice(&bytes[..len]);
}

/// RFC 3986 unreserved query-value percent encoding (spaces -> `%20`, `+` -> `%2B`).
/// Decodes identically under both Android `Uri.getQueryParameter` and iOS `URLComponents`.
fn percent_encode_query_value(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for &b in value.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes `%XX` sequences into UTF-8. Preserves literal `+` (matching iOS `URLComponents`;
/// Android `Uri.Builder` emits `%20` for spaces and `%2B` for `+`).
fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

impl VerificationQr {
    /// Deterministic canonical bytes signed by the identity's Ed25519 key.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        append_len_prefixed_field(&mut out, VERIFICATION_QR_CONTEXT);
        append_len_prefixed_field(&mut out, &self.v.to_string());
        append_len_prefixed_field(&mut out, &self.noise_key_hex.to_ascii_lowercase());
        append_len_prefixed_field(&mut out, &self.sign_key_hex.to_ascii_lowercase());
        append_len_prefixed_field(&mut out, self.npub.as_deref().unwrap_or(""));
        append_len_prefixed_field(&mut out, &self.nickname);
        append_len_prefixed_field(&mut out, &self.ts.to_string());
        append_len_prefixed_field(&mut out, &self.nonce_b64);
        out
    }

    /// Encodes as a `bitchat://verify?...` URI string matching iOS and Android parameter order.
    pub fn to_url_string(&self) -> String {
        let mut out = String::with_capacity(320);
        out.push_str("bitchat://verify?v=");
        out.push_str(&self.v.to_string());
        out.push_str("&noise=");
        out.push_str(&percent_encode_query_value(&self.noise_key_hex));
        out.push_str("&sign=");
        out.push_str(&percent_encode_query_value(&self.sign_key_hex));
        out.push_str("&nick=");
        out.push_str(&percent_encode_query_value(&self.nickname));
        out.push_str("&ts=");
        out.push_str(&self.ts.to_string());
        out.push_str("&nonce=");
        out.push_str(&percent_encode_query_value(&self.nonce_b64));
        out.push_str("&sig=");
        out.push_str(&percent_encode_query_value(&self.sig_hex));
        if let Some(ref npub) = self.npub {
            out.push_str("&npub=");
            out.push_str(&percent_encode_query_value(npub));
        }
        out
    }

    /// Parses a `bitchat://verify?...` URI string (version 1).
    pub fn from_url_string(url_string: &str) -> Option<Self> {
        let rest = url_string.strip_prefix("bitchat://verify")?;
        let query_with_frag = rest.strip_prefix('?')?;
        let query = query_with_frag
            .split_once('#')
            .map_or(query_with_frag, |(q, _)| q);

        let mut v_str: Option<String> = None;
        let mut noise: Option<String> = None;
        let mut sign: Option<String> = None;
        let mut nick: Option<String> = None;
        let mut ts_str: Option<String> = None;
        let mut nonce: Option<String> = None;
        let mut sig: Option<String> = None;
        let mut npub: Option<String> = None;

        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_val) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => continue,
            };
            let key = percent_decode_utf8(raw_key)?;
            let val = percent_decode_utf8(raw_val)?;
            match key.as_str() {
                "v" if v_str.is_none() => v_str = Some(val),
                "noise" if noise.is_none() => noise = Some(val),
                "sign" if sign.is_none() => sign = Some(val),
                "nick" if nick.is_none() => nick = Some(val),
                "ts" if ts_str.is_none() => ts_str = Some(val),
                "nonce" if nonce.is_none() => nonce = Some(val),
                "sig" if sig.is_none() => sig = Some(val),
                "npub" if npub.is_none() => npub = Some(val),
                _ => {}
            }
        }

        let v: u32 = v_str?.parse().ok()?;
        if v != VERIFICATION_QR_VERSION {
            return None;
        }
        let ts: i64 = ts_str?.parse().ok()?;

        Some(Self {
            v,
            noise_key_hex: noise?,
            sign_key_hex: sign?,
            npub,
            nickname: nick?,
            ts,
            nonce_b64: nonce?,
            sig_hex: sig?,
        })
    }
}

/// Absolute timestamp skew in seconds, saturating at `i64::MAX` on overflow.
pub fn qr_timestamp_skew_seconds(now_secs: i64, qr_timestamp_secs: i64) -> i64 {
    let diff = now_secs.abs_diff(qr_timestamp_secs);
    if diff > (i64::MAX as u64) {
        i64::MAX
    } else {
        diff as i64
    }
}

/// Generates a fresh 16-byte CSPRNG nonce encoded as URL-safe Base64 without padding.
pub fn generate_verification_nonce_b64() -> Result<String, CryptoError> {
    let mut nonce = [0u8; VERIFICATION_NONCE_BYTES];
    random_bytes(&mut nonce)?;
    Ok(URL_SAFE_NO_PAD.encode(nonce))
}

/// Constructs and Ed25519-signs a fresh version-1 verification QR payload.
pub fn build_signed_verification_qr(
    noise_public_key: &[u8],
    signing_seed: &[u8],
    nickname: &str,
    npub: Option<&str>,
    now_secs: i64,
) -> Result<VerificationQr, CryptoError> {
    if noise_public_key.len() != 32 {
        return Err(CryptoError::InvalidKeyLength);
    }
    let sign_pub = ed25519_derive_public_key(signing_seed)?;
    let nonce_b64 = generate_verification_nonce_b64()?;
    let mut qr = VerificationQr {
        v: VERIFICATION_QR_VERSION,
        noise_key_hex: hex::encode(noise_public_key),
        sign_key_hex: hex::encode(sign_pub),
        npub: npub.map(str::to_owned),
        nickname: nickname.to_owned(),
        ts: now_secs,
        nonce_b64,
        sig_hex: String::new(),
    };
    let sig = ed25519_sign(signing_seed, &qr.canonical_bytes())?;
    qr.sig_hex = hex::encode(sig);
    Ok(qr)
}

/// Parses, checks bidirectional timestamp freshness, and verifies the embedded Ed25519 signature
/// of a scanned `bitchat://verify?...` QR string.
pub fn verify_scanned_qr(
    url_string: &str,
    now_secs: i64,
    max_skew_secs: i64,
) -> Option<VerificationQr> {
    let qr = VerificationQr::from_url_string(url_string)?;
    if !is_qr_timestamp_fresh(qr.ts, now_secs, max_skew_secs) {
        return None;
    }
    let sig = hex::decode(&qr.sig_hex).ok()?;
    let sign_key = hex::decode(&qr.sign_key_hex).ok()?;
    if ed25519_verify(&sign_key, &qr.canonical_bytes(), &sig) {
        Some(qr)
    } else {
        None
    }
}

/// Encodes a verification challenge TLV body:
/// `[0x01][len<=255][noise_key_hex_utf8][0x02][len<=255][nonce_a]`.
pub fn encode_verify_challenge(noise_key_hex: &str, nonce_a: &[u8]) -> Vec<u8> {
    let noise_bytes = noise_key_hex.as_bytes();
    let n_len = noise_bytes.len().min(255);
    let a_len = nonce_a.len().min(255);
    let mut out = Vec::with_capacity(4 + n_len + a_len);
    out.push(TLV_NOISE_KEY);
    out.push(n_len as u8);
    out.extend_from_slice(&noise_bytes[..n_len]);
    out.push(TLV_NONCE);
    out.push(a_len as u8);
    out.extend_from_slice(&nonce_a[..a_len]);
    out
}

/// Zero-allocation raw TLV parser for verification challenges.
pub(crate) fn decode_verify_challenge_raw(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut idx = 0usize;
    if data.get(idx).copied()? != TLV_NOISE_KEY {
        return None;
    }
    idx += 1;
    let l1 = usize::from(data.get(idx).copied()?);
    idx += 1;
    let noise_bytes = data.get(idx..idx.checked_add(l1)?)?;
    idx += l1;

    if data.get(idx).copied()? != TLV_NONCE {
        return None;
    }
    idx += 1;
    let l2 = usize::from(data.get(idx).copied()?);
    idx += 1;
    let nonce_bytes = data.get(idx..idx.checked_add(l2)?)?;

    Some((noise_bytes, nonce_bytes))
}

/// Decodes a verification challenge TLV body (unsigned 1-byte lengths 0..=255).
pub fn decode_verify_challenge(data: &[u8]) -> Option<VerifyChallenge> {
    let (noise_bytes, nonce_bytes) = decode_verify_challenge_raw(data)?;
    let noise_key_hex = core::str::from_utf8(noise_bytes).ok()?.to_owned();
    Some(VerifyChallenge {
        noise_key_hex,
        nonce_a: nonce_bytes.to_vec(),
    })
}

/// Builds the Ed25519 signing preimage for a verification response:
/// `"bitchat-verify-resp-v1" || len_u8(noise) || noise_utf8[..len] || nonce_a`.
pub fn verify_response_signing_preimage(noise_key_hex: &str, nonce_a: &[u8]) -> Vec<u8> {
    let noise_bytes = noise_key_hex.as_bytes();
    let n_len = noise_bytes.len().min(255);
    let mut out =
        Vec::with_capacity(VERIFICATION_RESPONSE_CONTEXT.len() + 1 + n_len + nonce_a.len());
    out.extend_from_slice(VERIFICATION_RESPONSE_CONTEXT.as_bytes());
    out.push(n_len as u8);
    out.extend_from_slice(&noise_bytes[..n_len]);
    out.extend_from_slice(nonce_a);
    out
}

/// Encodes a verification response TLV body given a precomputed signature:
/// `[0x01][len][noise][0x02][len][nonce][0x03][len][signature]`.
pub fn encode_verify_response_with_signature(
    noise_key_hex: &str,
    nonce_a: &[u8],
    signature: &[u8],
) -> Vec<u8> {
    let noise_bytes = noise_key_hex.as_bytes();
    let n_len = noise_bytes.len().min(255);
    let a_len = nonce_a.len().min(255);
    let s_len = signature.len().min(255);
    let mut out = Vec::with_capacity(6 + n_len + a_len + s_len);
    out.push(TLV_NOISE_KEY);
    out.push(n_len as u8);
    out.extend_from_slice(&noise_bytes[..n_len]);
    out.push(TLV_NONCE);
    out.push(a_len as u8);
    out.extend_from_slice(&nonce_a[..a_len]);
    out.push(TLV_SIGNATURE);
    out.push(s_len as u8);
    out.extend_from_slice(&signature[..s_len]);
    out
}

/// Signs and encodes a verification response TLV body with a 32-byte Ed25519 seed.
pub fn build_verify_response(
    noise_key_hex: &str,
    nonce_a: &[u8],
    signing_seed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let preimage = verify_response_signing_preimage(noise_key_hex, nonce_a);
    let sig = ed25519_sign(signing_seed, &preimage)?;
    Ok(encode_verify_response_with_signature(
        noise_key_hex,
        nonce_a,
        &sig,
    ))
}

/// Zero-allocation raw TLV parser for verification responses.
pub(crate) fn decode_verify_response_raw(data: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let mut idx = 0usize;
    if data.get(idx).copied()? != TLV_NOISE_KEY {
        return None;
    }
    idx += 1;
    let l1 = usize::from(data.get(idx).copied()?);
    idx += 1;
    let noise_bytes = data.get(idx..idx.checked_add(l1)?)?;
    idx += l1;

    if data.get(idx).copied()? != TLV_NONCE {
        return None;
    }
    idx += 1;
    let l2 = usize::from(data.get(idx).copied()?);
    idx += 1;
    let nonce_bytes = data.get(idx..idx.checked_add(l2)?)?;
    idx += l2;

    if data.get(idx).copied()? != TLV_SIGNATURE {
        return None;
    }
    idx += 1;
    let l3 = usize::from(data.get(idx).copied()?);
    idx += 1;
    let sig_bytes = data.get(idx..idx.checked_add(l3)?)?;

    Some((noise_bytes, nonce_bytes, sig_bytes))
}

/// Decodes a verification response TLV body (unsigned 1-byte lengths 0..=255).
pub fn decode_verify_response(data: &[u8]) -> Option<VerifyResponse> {
    let (noise_bytes, nonce_bytes, sig_bytes) = decode_verify_response_raw(data)?;
    let noise_key_hex = core::str::from_utf8(noise_bytes).ok()?.to_owned();
    Some(VerifyResponse {
        noise_key_hex,
        nonce_a: nonce_bytes.to_vec(),
        signature: sig_bytes.to_vec(),
    })
}

/// Verifies a verification response's Ed25519 signature against the signer's hex public key.
pub fn verify_response_signature(
    noise_key_hex: &str,
    nonce_a: &[u8],
    signature: &[u8],
    signer_public_key_hex: &str,
) -> bool {
    let Ok(signer_pub) = hex::decode(signer_public_key_hex) else {
        return false;
    };
    let preimage = verify_response_signing_preimage(noise_key_hex, nonce_a);
    ed25519_verify(&signer_pub, &preimage, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Ed25519Keypair, X25519Keypair};

    #[test]
    fn qr_sign_url_roundtrip_and_verify() {
        let noise = X25519Keypair::generate().unwrap();
        let signing = Ed25519Keypair::generate().unwrap();
        let now = 1_700_000_000i64;

        let qr = build_signed_verification_qr(
            noise.public_key_bytes(),
            signing.seed_bytes(),
            "alice + bob & friends",
            Some("npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"),
            now,
        )
        .unwrap();
        let url = qr.to_url_string();
        assert!(url.starts_with("bitchat://verify?v=1&noise="));
        assert!(url.contains("alice%20%2B%20bob%20%26%20friends"));

        let parsed = VerificationQr::from_url_string(&url).unwrap();
        assert_eq!(parsed, qr);

        let verified = verify_scanned_qr(&url, now + 60, 300).unwrap();
        assert_eq!(verified, qr);

        // Stale or future beyond skew rejected
        assert!(verify_scanned_qr(&url, now + 301, 300).is_none());
        assert!(verify_scanned_qr(&url, now - 301, 300).is_none());

        // Tampering nickname breaks signature
        let tampered = url.replace("friends", "mallory");
        assert!(verify_scanned_qr(&tampered, now, 300).is_none());
    }

    #[test]
    fn qr_rejects_wrong_version_scheme_and_extreme_timestamps() {
        let signing = Ed25519Keypair::generate().unwrap();
        let noise = X25519Keypair::generate().unwrap();
        for bad_ts in [i64::MIN, i64::MAX] {
            let qr = build_signed_verification_qr(
                noise.public_key_bytes(),
                signing.seed_bytes(),
                "alice",
                None,
                bad_ts,
            )
            .unwrap();
            assert!(verify_scanned_qr(&qr.to_url_string(), 1_700_000_000, 60).is_none());
        }

        let valid = build_signed_verification_qr(
            noise.public_key_bytes(),
            signing.seed_bytes(),
            "alice",
            None,
            1_700_000_000,
        )
        .unwrap();
        let v2_url = valid.to_url_string().replace("?v=1&", "?v=2&");
        assert!(VerificationQr::from_url_string(&v2_url).is_none());
        assert!(VerificationQr::from_url_string("https://verify?v=1").is_none());
    }

    #[test]
    fn qr_skew_matches_saturating_spec() {
        assert_eq!(qr_timestamp_skew_seconds(1_700_000_000, 1_700_000_000), 0);
        assert_eq!(qr_timestamp_skew_seconds(1_700_000_060, 1_700_000_000), 60);
        assert_eq!(qr_timestamp_skew_seconds(0, i64::MIN), i64::MAX);
        assert_eq!(qr_timestamp_skew_seconds(i64::MIN, 0), i64::MAX);
        assert_eq!(qr_timestamp_skew_seconds(i64::MAX, i64::MIN), i64::MAX);
        assert_eq!(qr_timestamp_skew_seconds(i64::MIN, i64::MIN + 1), 1);
    }

    #[test]
    fn challenge_response_roundtrip_verify_and_high_byte_lengths() {
        let signing = Ed25519Keypair::generate().unwrap();
        let noise_hex = "ab".repeat(32);
        let nonce = vec![0x42u8; 16];

        let challenge_tlv = encode_verify_challenge(&noise_hex, &nonce);
        let decoded_ch = decode_verify_challenge(&challenge_tlv).unwrap();
        assert_eq!(decoded_ch.noise_key_hex, noise_hex);
        assert_eq!(decoded_ch.nonce_a, nonce);

        let resp_tlv = build_verify_response(&noise_hex, &nonce, signing.seed_bytes()).unwrap();
        let decoded_resp = decode_verify_response(&resp_tlv).unwrap();
        assert_eq!(decoded_resp.noise_key_hex, noise_hex);
        assert_eq!(decoded_resp.nonce_a, nonce);
        assert_eq!(decoded_resp.signature.len(), 64);

        let pub_hex = hex::encode(signing.public_key_bytes());
        assert!(verify_response_signature(
            &decoded_resp.noise_key_hex,
            &decoded_resp.nonce_a,
            &decoded_resp.signature,
            &pub_hex
        ));
        assert!(!verify_response_signature(
            &decoded_resp.noise_key_hex,
            &[0x99u8; 16],
            &decoded_resp.signature,
            &pub_hex
        ));

        // Regression test for Kotlin signed-byte bug: lengths >= 128 must decode cleanly.
        let long_nonce = vec![0x7au8; 200];
        let ch_long = encode_verify_challenge(&noise_hex, &long_nonce);
        let dec_long = decode_verify_challenge(&ch_long).unwrap();
        assert_eq!(dec_long.nonce_a.len(), 200);
    }
}
