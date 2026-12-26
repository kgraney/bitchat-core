//! Cross-platform QR verification and Noise challenge-response protocol.
//!
//! Wire-compatible with both iOS (`VerificationService.swift`) and Android
//! (`VerificationService.kt`).

use std::collections::HashMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::error::CryptoError;
use crate::keys::{
    ed25519_derive_public_key, ed25519_sign, ed25519_verify, is_qr_timestamp_fresh, random_bytes,
    validate_x25519_public_key,
};

/// Domain separation prefix for signed verification QR codes.
pub const VERIFICATION_QR_CONTEXT: &str = "bitchat-verify-v1";
/// Domain separation prefix for signed verification challenge responses.
pub const VERIFICATION_RESPONSE_CONTEXT: &str = "bitchat-verify-resp-v1";
/// Current verification QR schema version.
pub const VERIFICATION_QR_VERSION: u32 = 1;
/// Length of random QR nonce in bytes (16 bytes -> 22 base64url chars).
pub const VERIFICATION_NONCE_BYTES: usize = 16;
/// Default timeout for a pending QR verification challenge/response (20 seconds).
pub const DEFAULT_PENDING_VERIFICATION_TIMEOUT_MS: u64 = 20_000;
/// Minimum allowed pending QR verification timeout (1 second).
pub const MIN_PENDING_VERIFICATION_TIMEOUT_MS: u64 = 1_000;
/// Window during which reciprocal QR verifications trigger a mutual-verification notice (10 min).
pub const MUTUAL_VERIFICATION_WINDOW_MS: u64 = 600_000;
/// Cooldown between mutual-verification toasts for the same peer fingerprint (60 seconds).
pub const MUTUAL_VERIFICATION_TOAST_COOLDOWN_MS: u64 = 60_000;
/// Upper bound on tracked peers/fingerprints inside `QrVerificationSessionState`.
pub const MAX_TRACKED_VERIFICATION_ENTRIES: usize = 512;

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
    if qr.noise_key_hex.len() != 64 || qr.sign_key_hex.len() != 64 {
        return None;
    }
    let noise_key = hex::decode(&qr.noise_key_hex).ok()?;
    if !validate_x25519_public_key(&noise_key) {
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

/// Checks whether a pending QR verification created at `created_at_ms` has timed out at `now_ms`.
pub fn is_pending_verification_expired(created_at_ms: u64, now_ms: u64, timeout_ms: u64) -> bool {
    now_ms.saturating_sub(created_at_ms) >= timeout_ms.max(MIN_PENDING_VERIFICATION_TIMEOUT_MS)
}

/// Checks whether a mutual-verification notification is outside the 60 s per-fingerprint cooldown.
pub fn should_emit_mutual_toast(last_toast_at_ms: Option<u64>, now_ms: u64) -> bool {
    match last_toast_at_ms {
        None => true,
        Some(prev) => now_ms.saturating_sub(prev) > MUTUAL_VERIFICATION_TOAST_COOLDOWN_MS,
    }
}

/// Checks whether an out-of-band / live Noise public key matches an expected SHA-256 fingerprint
/// hex string (case-insensitive), returning the canonical lowercase fingerprint on match.
pub fn verify_authenticated_fingerprint(
    expected_fingerprint: &str,
    live_noise_public_key: &[u8],
) -> Option<String> {
    if expected_fingerprint.is_empty() || live_noise_public_key.len() != 32 {
        return None;
    }
    let live_fp = hex::encode(Sha256::digest(live_noise_public_key));
    if live_fp.eq_ignore_ascii_case(expected_fingerprint) {
        Some(live_fp)
    } else {
        None
    }
}

/// Computes the expected SHA-256 fingerprint for a QR's hex Noise key and verifies it matches
/// the live Noise session fingerprint.
pub fn match_qr_noise_key_to_session_fingerprint(
    qr_noise_key_hex: &str,
    active_session_fingerprint: Option<&str>,
) -> Option<String> {
    let active_fp = active_session_fingerprint?;
    let noise_bytes = hex::decode(qr_noise_key_hex).ok()?;
    verify_authenticated_fingerprint(active_fp, &noise_bytes)
}

/// Action returned by [`QrVerificationSessionState::begin_verification`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeginVerificationAction {
    /// An identical unsent pre-handshake verification is already queued while Noise handshakes.
    AlreadyPendingHandshake,
    /// Noise session is already established: transmit this verification challenge immediately.
    SendChallenge {
        noise_key_hex: String,
        nonce_a: Vec<u8>,
    },
    /// No established Noise session yet: initiate a Noise handshake; call `on_peer_authenticated`
    /// once established to retrieve the deferred challenge.
    InitiateHandshake,
}

/// Outcome returned by [`QrVerificationSessionState::on_receive_challenge`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiveChallengeOutcome {
    /// Malformed payload, addressed to another Noise key, or duplicate nonce replay.
    Ignored,
    /// Valid fresh challenge: transmit a signed verification response for `(noise_key_hex, nonce_a)`.
    Respond {
        noise_key_hex: String,
        nonce_a: Vec<u8>,
        notify_mutual: bool,
    },
}

/// Outcome returned by [`QrVerificationSessionState::on_receive_response`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiveResponseOutcome {
    /// Malformed payload, no active non-expired pending verification, nonce/key mismatch, or bad sig.
    Ignored,
    /// Valid signature, but the active Noise session fingerprint does not match the scanned QR's
    /// Noise static public key (fail-closed anti-short-ID-confusion protection).
    RejectedSessionFingerprintMismatch,
    /// Verification succeeded: persist `fingerprint` as verified and notify the user.
    Verified {
        fingerprint: String,
        noise_key_hex: String,
        notify_mutual: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingVerification {
    noise_key_hex: String,
    sign_key_hex: String,
    nonce_a: Vec<u8>,
    created_at_ms: u64,
    sent: bool,
}

/// Sans-I/O QR verification session state machine shared across iOS and Android.
///
/// Enforces:
/// - 20-second pending challenge/response expiration (`prune_expired`), preventing wedged re-scans
/// - Disconnect cleanup (`on_peer_disconnected`) and rehandshake resend (`on_handshake_required`)
/// - Nonce replay deduplication on inbound challenges (`last_verify_nonce_by_peer`)
/// - Strict binding check verifying `SHA-256(pending.noise_key_hex) == active_session_fingerprint`
/// - Mutual verification detection (10-minute window) with 60-second toast cooldown
/// - Bounded in-memory maps (`MAX_TRACKED_VERIFICATION_ENTRIES = 512`)
#[derive(Debug, Clone)]
pub struct QrVerificationSessionState {
    pending_timeout_ms: u64,
    pending: HashMap<String, PendingVerification>,
    last_verify_nonce_by_peer: HashMap<String, (Vec<u8>, u64)>,
    last_inbound_challenge_at_ms: HashMap<String, u64>,
    last_mutual_toast_at_ms: HashMap<String, u64>,
}

impl Default for QrVerificationSessionState {
    fn default() -> Self {
        Self::new(DEFAULT_PENDING_VERIFICATION_TIMEOUT_MS)
    }
}

impl QrVerificationSessionState {
    pub fn new(pending_timeout_ms: u64) -> Self {
        Self {
            pending_timeout_ms: pending_timeout_ms.max(MIN_PENDING_VERIFICATION_TIMEOUT_MS),
            pending: HashMap::new(),
            last_verify_nonce_by_peer: HashMap::new(),
            last_inbound_challenge_at_ms: HashMap::new(),
            last_mutual_toast_at_ms: HashMap::new(),
        }
    }

    pub fn pending_timeout_ms(&self) -> u64 {
        self.pending_timeout_ms
    }

    /// Removes expired pending verifications and returns their peer IDs.
    pub fn prune_expired(&mut self, now_ms: u64) -> Vec<String> {
        let timeout = self.pending_timeout_ms;
        let expired: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, p)| is_pending_verification_expired(p.created_at_ms, now_ms, timeout))
            .map(|(k, _)| k.clone())
            .collect();
        for peer_id in &expired {
            self.pending.remove(peer_id);
        }
        expired
    }

    /// Returns `true` if any non-expired pending verification is still waiting to send its challenge.
    pub fn has_unsent_pending(&self, now_ms: u64) -> bool {
        let timeout = self.pending_timeout_ms;
        self.pending
            .values()
            .any(|p| !p.sent && !is_pending_verification_expired(p.created_at_ms, now_ms, timeout))
    }

    /// Returns the number of active (non-expired) pending verifications.
    pub fn pending_count(&self, now_ms: u64) -> usize {
        let timeout = self.pending_timeout_ms;
        self.pending
            .values()
            .filter(|p| !is_pending_verification_expired(p.created_at_ms, now_ms, timeout))
            .count()
    }

    /// Clears pending QR verification state for a disconnected peer so dropped BLE packets
    /// cannot wedge future scans.
    pub fn on_peer_disconnected(&mut self, peer_id: &str) {
        let normalized = peer_id.to_ascii_lowercase();
        self.pending
            .retain(|k, _| !k.eq_ignore_ascii_case(&normalized));
    }

    /// Marks an already-sent pending verification as unsent when the Noise session must rehandshake,
    /// so the challenge is automatically re-transmitted after authentication completes.
    pub fn on_handshake_required(&mut self, peer_id: &str, now_ms: u64) {
        self.prune_expired(now_ms);
        if let Some(pending) = self.pending.get_mut(&peer_id.to_ascii_lowercase()) {
            if pending.sent {
                pending.sent = false;
            }
        }
    }

    /// Starts (or refreshes) QR verification for `peer_id` with a fresh 16-byte CSPRNG nonce.
    pub fn begin_verification(
        &mut self,
        peer_id: &str,
        qr_noise_key_hex: &str,
        qr_sign_key_hex: &str,
        has_established_session: bool,
        now_ms: u64,
    ) -> Result<BeginVerificationAction, CryptoError> {
        let mut nonce = vec![0u8; VERIFICATION_NONCE_BYTES];
        random_bytes(&mut nonce)?;
        Ok(self.begin_verification_with_nonce(
            peer_id,
            qr_noise_key_hex,
            qr_sign_key_hex,
            nonce,
            has_established_session,
            now_ms,
        ))
    }

    /// Deterministic version of [`Self::begin_verification`] accepting an explicit challenge nonce.
    pub fn begin_verification_with_nonce(
        &mut self,
        peer_id: &str,
        qr_noise_key_hex: &str,
        qr_sign_key_hex: &str,
        nonce_a: Vec<u8>,
        has_established_session: bool,
        now_ms: u64,
    ) -> BeginVerificationAction {
        self.prune_expired(now_ms);
        let key = peer_id.to_ascii_lowercase();

        if let Some(existing) = self.pending.get(&key) {
            if !existing.sent
                && !has_established_session
                && existing
                    .noise_key_hex
                    .eq_ignore_ascii_case(qr_noise_key_hex)
                && existing.sign_key_hex.eq_ignore_ascii_case(qr_sign_key_hex)
            {
                return BeginVerificationAction::AlreadyPendingHandshake;
            }
        }

        evict_oldest_if_full(&mut self.pending, &key, |p| p.created_at_ms);

        let pending = PendingVerification {
            noise_key_hex: qr_noise_key_hex.to_owned(),
            sign_key_hex: qr_sign_key_hex.to_owned(),
            nonce_a: nonce_a.clone(),
            created_at_ms: now_ms,
            sent: has_established_session,
        };
        self.pending.insert(key, pending);

        if has_established_session {
            BeginVerificationAction::SendChallenge {
                noise_key_hex: qr_noise_key_hex.to_owned(),
                nonce_a,
            }
        } else {
            BeginVerificationAction::InitiateHandshake
        }
    }

    /// Called once a Noise session authenticates with `peer_id`. Returns the deferred challenge
    /// to transmit if a non-expired, unsent pending verification exists.
    pub fn on_peer_authenticated(&mut self, peer_id: &str, now_ms: u64) -> Option<VerifyChallenge> {
        self.prune_expired(now_ms);
        let key = peer_id.to_ascii_lowercase();
        let pending = self.pending.get_mut(&key)?;
        if pending.sent {
            return None;
        }
        pending.sent = true;
        Some(VerifyChallenge {
            noise_key_hex: pending.noise_key_hex.clone(),
            nonce_a: pending.nonce_a.clone(),
        })
    }

    /// Processes an inbound `NoisePayloadType::VerifyChallenge` payload.
    pub fn on_receive_challenge(
        &mut self,
        peer_id: &str,
        payload: &[u8],
        my_noise_key_hex: &str,
        peer_fingerprint: Option<&str>,
        peer_is_already_verified: bool,
        now_ms: u64,
    ) -> ReceiveChallengeOutcome {
        let Some(challenge) = decode_verify_challenge(payload) else {
            return ReceiveChallengeOutcome::Ignored;
        };
        if !challenge
            .noise_key_hex
            .eq_ignore_ascii_case(my_noise_key_hex)
        {
            return ReceiveChallengeOutcome::Ignored;
        }
        let peer_key = peer_id.to_ascii_lowercase();
        if let Some((last_nonce, _)) = self.last_verify_nonce_by_peer.get(&peer_key) {
            if *last_nonce == challenge.nonce_a {
                return ReceiveChallengeOutcome::Ignored;
            }
        }
        evict_oldest_if_full(&mut self.last_verify_nonce_by_peer, &peer_key, |(_, ts)| {
            *ts
        });
        self.last_verify_nonce_by_peer
            .insert(peer_key, (challenge.nonce_a.clone(), now_ms));

        let mut notify_mutual = false;
        if let Some(fp) = peer_fingerprint.filter(|f| !f.is_empty()) {
            let fp_key = fp.to_ascii_lowercase();
            evict_oldest_if_full(&mut self.last_inbound_challenge_at_ms, &fp_key, |ts| *ts);
            self.last_inbound_challenge_at_ms
                .insert(fp_key.clone(), now_ms);

            if peer_is_already_verified
                && should_emit_mutual_toast(
                    self.last_mutual_toast_at_ms.get(&fp_key).copied(),
                    now_ms,
                )
            {
                evict_oldest_if_full(&mut self.last_mutual_toast_at_ms, &fp_key, |ts| *ts);
                self.last_mutual_toast_at_ms.insert(fp_key, now_ms);
                notify_mutual = true;
            }
        }

        ReceiveChallengeOutcome::Respond {
            noise_key_hex: challenge.noise_key_hex,
            nonce_a: challenge.nonce_a,
            notify_mutual,
        }
    }

    /// Processes an inbound `NoisePayloadType::VerifyResponse` payload, enforcing pending
    /// expiration, nonce/key match, Ed25519 signature validity, AND live Noise session
    /// fingerprint binding (`SHA-256(pending.noise_key_hex) == active_session_fingerprint`).
    pub fn on_receive_response(
        &mut self,
        peer_id: &str,
        payload: &[u8],
        active_session_fingerprint: Option<&str>,
        now_ms: u64,
    ) -> ReceiveResponseOutcome {
        self.prune_expired(now_ms);
        let Some(resp) = decode_verify_response(payload) else {
            return ReceiveResponseOutcome::Ignored;
        };
        let peer_key = peer_id.to_ascii_lowercase();
        let Some(pending) = self.pending.get(&peer_key) else {
            return ReceiveResponseOutcome::Ignored;
        };
        if !resp
            .noise_key_hex
            .eq_ignore_ascii_case(&pending.noise_key_hex)
            || resp.nonce_a != pending.nonce_a
        {
            return ReceiveResponseOutcome::Ignored;
        }
        if !verify_response_signature(
            &resp.noise_key_hex,
            &resp.nonce_a,
            &resp.signature,
            &pending.sign_key_hex,
        ) {
            return ReceiveResponseOutcome::Ignored;
        }

        // Signature verified; consume pending state regardless of session binding outcome.
        let pending = self.pending.remove(&peer_key).expect("checked above");

        let Some(verified_fp) = match_qr_noise_key_to_session_fingerprint(
            &pending.noise_key_hex,
            active_session_fingerprint,
        ) else {
            return ReceiveResponseOutcome::RejectedSessionFingerprintMismatch;
        };

        let mut notify_mutual = false;
        if let Some(last_ch) = self.last_inbound_challenge_at_ms.get(&verified_fp).copied() {
            if now_ms.saturating_sub(last_ch) < MUTUAL_VERIFICATION_WINDOW_MS
                && should_emit_mutual_toast(
                    self.last_mutual_toast_at_ms.get(&verified_fp).copied(),
                    now_ms,
                )
            {
                evict_oldest_if_full(&mut self.last_mutual_toast_at_ms, &verified_fp, |ts| *ts);
                self.last_mutual_toast_at_ms
                    .insert(verified_fp.clone(), now_ms);
                notify_mutual = true;
            }
        }

        ReceiveResponseOutcome::Verified {
            fingerprint: verified_fp,
            noise_key_hex: pending.noise_key_hex,
            notify_mutual,
        }
    }

    /// Clears all in-memory verification session state (e.g., on panic wipe).
    pub fn clear(&mut self) {
        self.pending.clear();
        self.last_verify_nonce_by_peer.clear();
        self.last_inbound_challenge_at_ms.clear();
        self.last_mutual_toast_at_ms.clear();
    }
}

fn evict_oldest_if_full<V, F>(map: &mut HashMap<String, V>, incoming_key: &str, ts_of: F)
where
    F: Fn(&V) -> u64,
{
    if map.len() < MAX_TRACKED_VERIFICATION_ENTRIES || map.contains_key(incoming_key) {
        return;
    }
    if let Some(oldest_key) = map
        .iter()
        .min_by_key(|(k, v)| (ts_of(v), k.as_str()))
        .map(|(k, _)| k.clone())
    {
        map.remove(&oldest_key);
    }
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

    #[test]
    fn session_state_enforces_fingerprint_binding_timeout_disconnect_and_mutual_toast() {
        let bob_noise = X25519Keypair::generate().unwrap();
        let bob_sign = Ed25519Keypair::generate().unwrap();
        let mallory_noise = X25519Keypair::generate().unwrap();

        let bob_noise_hex = hex::encode(bob_noise.public_key_bytes());
        let bob_sign_hex = hex::encode(bob_sign.public_key_bytes());
        let bob_fp = hex::encode(Sha256::digest(bob_noise.public_key_bytes()));
        let mallory_fp = hex::encode(Sha256::digest(mallory_noise.public_key_bytes()));

        let mut state = QrVerificationSessionState::default();
        let nonce = vec![0x55u8; 16];

        // 1. Pre-handshake defer + idempotent rescan while handshake in progress
        assert_eq!(
            state.begin_verification_with_nonce(
                "peer1",
                &bob_noise_hex,
                &bob_sign_hex,
                nonce.clone(),
                false,
                1_000,
            ),
            BeginVerificationAction::InitiateHandshake
        );
        assert!(state.has_unsent_pending(1_000));
        assert_eq!(
            state.begin_verification_with_nonce(
                "peer1",
                &bob_noise_hex,
                &bob_sign_hex,
                vec![0x66u8; 16],
                false,
                2_000,
            ),
            BeginVerificationAction::AlreadyPendingHandshake
        );

        // 2. Peer authenticates -> emits deferred challenge
        let ch = state.on_peer_authenticated("peer1", 3_000).unwrap();
        assert_eq!(ch.noise_key_hex, bob_noise_hex);
        assert_eq!(ch.nonce_a, nonce);
        assert!(!state.has_unsent_pending(3_000));
        assert!(state.on_peer_authenticated("peer1", 3_100).is_none());

        // 3. Rehandshake resets sent flag so challenge resends on next auth
        state.on_handshake_required("peer1", 3_500);
        assert!(state.has_unsent_pending(3_500));
        assert!(state.on_peer_authenticated("peer1", 4_000).is_some());

        // 4. Valid signature with MISMATCHED active session fingerprint MUST be rejected
        let resp_tlv =
            build_verify_response(&bob_noise_hex, &nonce, bob_sign.seed_bytes()).unwrap();
        assert_eq!(
            state.on_receive_response("peer1", &resp_tlv, Some(&mallory_fp), 4_500),
            ReceiveResponseOutcome::RejectedSessionFingerprintMismatch
        );
        // Pending entry was consumed
        assert_eq!(state.pending_count(4_500), 0);

        // 5. Timeout expiry clears stale pending verification so re-scans never wedge
        let nonce2 = vec![0x77u8; 16];
        let _ = state.begin_verification_with_nonce(
            "peer1",
            &bob_noise_hex,
            &bob_sign_hex,
            nonce2.clone(),
            true,
            10_000,
        );
        let resp2 = build_verify_response(&bob_noise_hex, &nonce2, bob_sign.seed_bytes()).unwrap();
        assert_eq!(
            state.on_receive_response("peer1", &resp2, Some(&bob_fp), 30_000),
            ReceiveResponseOutcome::Ignored
        );

        // 6. Disconnect cleanup clears pending state
        let _ = state.begin_verification_with_nonce(
            "peer1",
            &bob_noise_hex,
            &bob_sign_hex,
            vec![0x88u8; 16],
            true,
            40_000,
        );
        state.on_peer_disconnected("PEER1");
        assert_eq!(state.pending_count(40_100), 0);

        // 7. Inbound challenge replay dedup + mutual verification notice + 60s toast cooldown
        let my_noise_hex = hex::encode(mallory_noise.public_key_bytes());
        let inbound_ch = encode_verify_challenge(&my_noise_hex, &[0xaa; 16]);
        assert_eq!(
            state.on_receive_challenge(
                "peer1",
                &inbound_ch,
                &my_noise_hex,
                Some(&bob_fp),
                false,
                50_000,
            ),
            ReceiveChallengeOutcome::Respond {
                noise_key_hex: my_noise_hex.clone(),
                nonce_a: vec![0xaa; 16],
                notify_mutual: false,
            }
        );
        // Same nonce replayed -> Ignored
        assert_eq!(
            state.on_receive_challenge(
                "peer1",
                &inbound_ch,
                &my_noise_hex,
                Some(&bob_fp),
                false,
                51_000,
            ),
            ReceiveChallengeOutcome::Ignored
        );

        // Now complete outbound verification within 10 min -> Verified + notify_mutual = true
        let nonce3 = vec![0x99u8; 16];
        assert_eq!(
            state.begin_verification_with_nonce(
                "peer1",
                &bob_noise_hex,
                &bob_sign_hex,
                nonce3.clone(),
                true,
                55_000,
            ),
            BeginVerificationAction::SendChallenge {
                noise_key_hex: bob_noise_hex.clone(),
                nonce_a: nonce3.clone(),
            }
        );
        let resp3 = build_verify_response(&bob_noise_hex, &nonce3, bob_sign.seed_bytes()).unwrap();
        assert_eq!(
            state.on_receive_response("peer1", &resp3, Some(&bob_fp), 56_000),
            ReceiveResponseOutcome::Verified {
                fingerprint: bob_fp.clone(),
                noise_key_hex: bob_noise_hex.clone(),
                notify_mutual: true,
            }
        );

        // Another inbound challenge within 60s cooldown suppresses duplicate mutual toast
        let inbound_ch2 = encode_verify_challenge(&my_noise_hex, &[0xbb; 16]);
        assert_eq!(
            state.on_receive_challenge(
                "peer1",
                &inbound_ch2,
                &my_noise_hex,
                Some(&bob_fp),
                true,
                80_000,
            ),
            ReceiveChallengeOutcome::Respond {
                noise_key_hex: my_noise_hex.clone(),
                nonce_a: vec![0xbb; 16],
                notify_mutual: false,
            }
        );
        // After 60s cooldown -> mutual toast fires again
        let inbound_ch3 = encode_verify_challenge(&my_noise_hex, &[0xcc; 16]);
        assert_eq!(
            state.on_receive_challenge(
                "peer1",
                &inbound_ch3,
                &my_noise_hex,
                Some(&bob_fp),
                true,
                117_000,
            ),
            ReceiveChallengeOutcome::Respond {
                noise_key_hex: my_noise_hex,
                nonce_a: vec![0xcc; 16],
                notify_mutual: true,
            }
        );
    }
}
