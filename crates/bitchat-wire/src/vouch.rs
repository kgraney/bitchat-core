//! Binary TLV codec for 1-hop Web-of-Trust vouch attestations (`NoisePayloadType::Vouch = 0x12`).
//!
//! Single attestation wire layout (1-byte length TLVs, canonical size = 144 bytes):
//! - `0x01`: `vouchee_fingerprint` (32 bytes, SHA-256 of vouchee Noise static key)
//! - `0x02`: `vouchee_signing_key` (32 bytes, Ed25519 verifying key)
//! - `0x03`: `timestamp_ms` (8 bytes big-endian `u64` Unix ms)
//! - `0x04`: `signature` (64 bytes, Ed25519 signature by voucher's signing key)
//!
//! Batch wire layout (body of `NoisePayloadType::Vouch`):
//! `[count: u8] || ([entry_len: u16 BE][attestation_tlv_bytes])*`

use crate::error::WireError;

/// Domain-separation prefix for `VouchAttestation` Ed25519 signatures (16 bytes).
pub const VOUCH_SIGNING_CONTEXT: &[u8] = b"bitchat-vouch-v1";
pub const VOUCH_FINGERPRINT_SIZE: usize = 32;
pub const VOUCH_SIGNING_KEY_SIZE: usize = 32;
pub const VOUCH_SIGNATURE_SIZE: usize = 64;
/// Canonical encoded size of a single `VouchAttestation` (`(2+32)+(2+32)+(2+8)+(2+64)`).
pub const VOUCH_ENCODED_SIZE: usize = 144;
/// Exact length of the signed domain-separated preimage (`16 + 32 + 32 + 8`).
pub const VOUCH_SIGNING_PREIMAGE_SIZE: usize = 88;
/// Maximum attestations accepted or encoded in one `NoisePayloadType::Vouch` batch.
pub const VOUCH_MAX_BATCH_COUNT: usize = 16;
/// Attestation validity lifetime (30 days in milliseconds).
pub const VOUCH_MAX_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1_000;
/// Maximum future clock skew permitted for an incoming attestation (1 hour in milliseconds).
pub const VOUCH_MAX_CLOCK_SKEW_MS: u64 = 60 * 60 * 1_000;
/// Maximum distinct vouchers retained per vouchee.
pub const VOUCH_MAX_VOUCHERS_PER_VOUCHEE: usize = 8;
/// Minimum interval between outbound vouch batches sent to the same verified peer (24 hours).
pub const VOUCH_BATCH_INTERVAL_MS: u64 = 24 * 60 * 60 * 1_000;

mod tags {
    pub const VOUCHEE_FINGERPRINT: u8 = 0x01;
    pub const VOUCHEE_SIGNING_KEY: u8 = 0x02;
    pub const TIMESTAMP_MS: u8 = 0x03;
    pub const SIGNATURE: u8 = 0x04;
}

/// Signed 1-hop Web-of-Trust vouch attestation.
///
/// The voucher's identity is intentionally omitted from the wire struct and verified
/// against the authenticated Noise session peer's Ed25519 signing key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VouchAttestation {
    pub vouchee_fingerprint: [u8; VOUCH_FINGERPRINT_SIZE],
    pub vouchee_signing_key: [u8; VOUCH_SIGNING_KEY_SIZE],
    pub timestamp_ms: u64,
    pub signature: [u8; VOUCH_SIGNATURE_SIZE],
}

/// Computes the exact 88-byte domain-separated Ed25519 signing preimage:
/// `b"bitchat-vouch-v1" || vouchee_fingerprint[32] || vouchee_signing_key[32] || BE64(timestamp_ms)`.
pub fn vouch_signing_preimage(
    vouchee_fingerprint: &[u8; VOUCH_FINGERPRINT_SIZE],
    vouchee_signing_key: &[u8; VOUCH_SIGNING_KEY_SIZE],
    timestamp_ms: u64,
) -> [u8; VOUCH_SIGNING_PREIMAGE_SIZE] {
    let mut out = [0u8; VOUCH_SIGNING_PREIMAGE_SIZE];
    out[..16].copy_from_slice(VOUCH_SIGNING_CONTEXT);
    out[16..48].copy_from_slice(vouchee_fingerprint);
    out[48..80].copy_from_slice(vouchee_signing_key);
    out[80..88].copy_from_slice(&timestamp_ms.to_be_bytes());
    out
}

/// Overflow-safe expiration & future-skew check matching iOS `VouchAttestation.isExpired(now:)`:
/// returns `true` iff `now_ms - timestamp_ms > 30d` or `timestamp_ms - now_ms > 1h`.
pub const fn vouch_is_expired(timestamp_ms: u64, now_ms: u64) -> bool {
    let age = (now_ms as i128) - (timestamp_ms as i128);
    age > (VOUCH_MAX_AGE_MS as i128) || age < -(VOUCH_MAX_CLOCK_SKEW_MS as i128)
}

impl VouchAttestation {
    pub fn signing_preimage(&self) -> [u8; VOUCH_SIGNING_PREIMAGE_SIZE] {
        vouch_signing_preimage(
            &self.vouchee_fingerprint,
            &self.vouchee_signing_key,
            self.timestamp_ms,
        )
    }

    pub const fn is_expired(&self, now_ms: u64) -> bool {
        vouch_is_expired(self.timestamp_ms, now_ms)
    }

    pub fn vouchee_fingerprint_hex(&self) -> String {
        hex::encode(self.vouchee_fingerprint)
    }

    /// Encodes into the canonical 144-byte 1-byte-length TLV wire format.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VOUCH_ENCODED_SIZE);
        out.push(tags::VOUCHEE_FINGERPRINT);
        out.push(VOUCH_FINGERPRINT_SIZE as u8);
        out.extend_from_slice(&self.vouchee_fingerprint);

        out.push(tags::VOUCHEE_SIGNING_KEY);
        out.push(VOUCH_SIGNING_KEY_SIZE as u8);
        out.extend_from_slice(&self.vouchee_signing_key);

        out.push(tags::TIMESTAMP_MS);
        out.push(8);
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());

        out.push(tags::SIGNATURE);
        out.push(VOUCH_SIGNATURE_SIZE as u8);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decodes a single 1-byte-length TLV vouch attestation.
    ///
    /// Rejects empty inputs, truncated headers/values, wrong widths on known tags,
    /// and missing required fields; skips unknown tags for forward compatibility.
    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        if data.is_empty() {
            return Err(WireError::MalformedTlv);
        }
        let mut offset = 0usize;
        let mut vouchee_fingerprint: Option<[u8; VOUCH_FINGERPRINT_SIZE]> = None;
        let mut vouchee_signing_key: Option<[u8; VOUCH_SIGNING_KEY_SIZE]> = None;
        let mut timestamp_ms: Option<u64> = None;
        let mut signature: Option<[u8; VOUCH_SIGNATURE_SIZE]> = None;

        while offset < data.len() {
            if data.len() - offset < 2 {
                return Err(WireError::MalformedTlv);
            }
            let tag = data[offset];
            let len = data[offset + 1] as usize;
            offset += 2;
            if data.len() - offset < len {
                return Err(WireError::MalformedTlv);
            }
            let value = &data[offset..offset + len];
            offset += len;

            match tag {
                tags::VOUCHEE_FINGERPRINT => {
                    if len != VOUCH_FINGERPRINT_SIZE {
                        return Err(WireError::MalformedTlv);
                    }
                    let mut buf = [0u8; VOUCH_FINGERPRINT_SIZE];
                    buf.copy_from_slice(value);
                    vouchee_fingerprint = Some(buf);
                }
                tags::VOUCHEE_SIGNING_KEY => {
                    if len != VOUCH_SIGNING_KEY_SIZE {
                        return Err(WireError::MalformedTlv);
                    }
                    let mut buf = [0u8; VOUCH_SIGNING_KEY_SIZE];
                    buf.copy_from_slice(value);
                    vouchee_signing_key = Some(buf);
                }
                tags::TIMESTAMP_MS => {
                    if len != 8 {
                        return Err(WireError::MalformedTlv);
                    }
                    let mut buf = [0u8; 8];
                    buf.copy_from_slice(value);
                    timestamp_ms = Some(u64::from_be_bytes(buf));
                }
                tags::SIGNATURE => {
                    if len != VOUCH_SIGNATURE_SIZE {
                        return Err(WireError::MalformedTlv);
                    }
                    let mut buf = [0u8; VOUCH_SIGNATURE_SIZE];
                    buf.copy_from_slice(value);
                    signature = Some(buf);
                }
                _ => {
                    // Forward-compatible skip of unknown TLV tags.
                }
            }
        }

        Ok(Self {
            vouchee_fingerprint: vouchee_fingerprint
                .ok_or(WireError::MissingRequiredField("vouchee_fingerprint"))?,
            vouchee_signing_key: vouchee_signing_key
                .ok_or(WireError::MissingRequiredField("vouchee_signing_key"))?,
            timestamp_ms: timestamp_ms.ok_or(WireError::MissingRequiredField("timestamp_ms"))?,
            signature: signature.ok_or(WireError::MissingRequiredField("signature"))?,
        })
    }

    /// Encodes a batch of `1..=VOUCH_MAX_BATCH_COUNT` attestations for `NoisePayloadType::Vouch`.
    pub fn encode_list(attestations: &[Self]) -> Result<Vec<u8>, WireError> {
        if attestations.is_empty() || attestations.len() > VOUCH_MAX_BATCH_COUNT {
            return Err(WireError::InvalidPayload(
                "vouch batch count must be 1..=16",
            ));
        }
        let mut out = Vec::with_capacity(1 + attestations.len() * (2 + VOUCH_ENCODED_SIZE));
        out.push(attestations.len() as u8);
        for item in attestations {
            let encoded = item.encode();
            let entry_len = u16::try_from(encoded.len())
                .map_err(|_| WireError::InvalidPayload("vouch entry exceeds u16"))?;
            out.extend_from_slice(&entry_len.to_be_bytes());
            out.extend_from_slice(&encoded);
        }
        Ok(out)
    }

    /// Decodes a `NoisePayloadType::Vouch` batch.
    ///
    /// Caps decoded count at `VOUCH_MAX_BATCH_COUNT` (16), stops on truncated framing,
    /// and skips individual malformed entries so one corrupt entry cannot poison valid peers.
    pub fn decode_list(data: &[u8]) -> Vec<Self> {
        if data.len() <= 1 {
            return Vec::new();
        }
        let limit = (data[0] as usize).min(VOUCH_MAX_BATCH_COUNT);
        let mut out = Vec::with_capacity(limit);
        let mut offset = 1usize;
        while out.len() < limit && offset < data.len() {
            if data.len() - offset < 2 {
                break;
            }
            let entry_len = u16::from_be_bytes([data[offset], data[offset + 1]]) as usize;
            offset += 2;
            if data.len() - offset < entry_len {
                break;
            }
            let entry_bytes = &data[offset..offset + entry_len];
            offset += entry_len;
            if let Ok(att) = Self::decode(entry_bytes) {
                out.push(att);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(byte: u8, ts: u64) -> VouchAttestation {
        VouchAttestation {
            vouchee_fingerprint: [byte; 32],
            vouchee_signing_key: [byte.wrapping_add(1); 32],
            timestamp_ms: ts,
            signature: [byte.wrapping_add(2); 64],
        }
    }

    #[test]
    fn single_and_batch_roundtrip_and_unknown_tlv_skip() {
        let a = sample(0x11, 1_700_000_000_000);
        let wire = a.encode();
        assert_eq!(wire.len(), VOUCH_ENCODED_SIZE);
        assert_eq!(VouchAttestation::decode(&wire).unwrap(), a);

        // Unknown TLV appended is skipped cleanly.
        let mut extended = wire.clone();
        extended.extend_from_slice(&[0x7f, 0x03, 0xaa, 0xbb, 0xcc]);
        assert_eq!(VouchAttestation::decode(&extended).unwrap(), a);

        // Truncated prefixes all rejected.
        for cut in 0..wire.len() {
            assert!(VouchAttestation::decode(&wire[..cut]).is_err());
        }

        // Batch round-trip & limits.
        let b = sample(0x22, 1_700_000_000_123);
        let list_wire = VouchAttestation::encode_list(&[a.clone(), b.clone()]).unwrap();
        assert_eq!(
            VouchAttestation::decode_list(&list_wire),
            vec![a.clone(), b.clone()]
        );
        assert!(VouchAttestation::encode_list(&[]).is_err());
        let too_many: Vec<_> = (0..17).map(|i| sample(i as u8, 1_000)).collect();
        assert!(VouchAttestation::encode_list(&too_many).is_err());

        // Malformed entry in middle is skipped without losing subsequent valid entry.
        let mut mixed = vec![2u8];
        mixed.extend_from_slice(&3u16.to_be_bytes());
        mixed.extend_from_slice(&[0x01, 0x01, 0x00]); // wrong fingerprint length
        let b_wire = b.encode();
        mixed.extend_from_slice(&(b_wire.len() as u16).to_be_bytes());
        mixed.extend_from_slice(&b_wire);
        assert_eq!(VouchAttestation::decode_list(&mixed), vec![b]);
    }

    #[test]
    fn vouch_expiry_handles_boundaries_and_overflow() {
        let now = 10_000_000_000u64;
        assert!(!vouch_is_expired(now, now));
        assert!(!vouch_is_expired(now - VOUCH_MAX_AGE_MS, now));
        assert!(vouch_is_expired(now - VOUCH_MAX_AGE_MS - 1, now));
        assert!(!vouch_is_expired(now + VOUCH_MAX_CLOCK_SKEW_MS, now));
        assert!(vouch_is_expired(now + VOUCH_MAX_CLOCK_SKEW_MS + 1, now));
        // Extreme u64 boundaries never panic or wrap.
        assert!(vouch_is_expired(0, u64::MAX));
        assert!(vouch_is_expired(u64::MAX, 0));
    }
}
