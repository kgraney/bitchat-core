use bitchat_wire as wire;

uniffi::setup_scaffolding!();

/// Wire-level encoding errors surfaced cleanly to Swift and Kotlin callers.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum WireError {
    #[error("unsupported packet version: {version}")]
    InvalidVersion { version: u8 },
    #[error("invalid packet header")]
    InvalidHeader,
    #[error("truncated wire frame")]
    TruncatedFrame,
    #[error("unexpected trailing bytes after frame")]
    TrailingBytes,
    #[error("payload length {actual} exceeds limit {limit}")]
    PayloadTooLarge { actual: u64, limit: u64 },
    #[error("invalid source route")]
    InvalidRoute,
    #[error("compressed payload is invalid or could not be decompressed")]
    CompressionError,
    #[error("declared decompressed size {declared} from {compressed} bytes exceeds {max_ratio}x limit")]
    DecompressionRatioExceeded {
        declared: u64,
        compressed: u64,
        max_ratio: u64,
    },
    #[error("decompressed size {actual} did not match declared size {declared}")]
    DecompressionSizeMismatch { declared: u64, actual: u64 },
}

impl From<wire::WireError> for WireError {
    fn from(err: wire::WireError) -> Self {
        match err {
            wire::WireError::InvalidVersion(version) => Self::InvalidVersion { version },
            wire::WireError::InvalidHeader => Self::InvalidHeader,
            wire::WireError::TruncatedFrame => Self::TruncatedFrame,
            wire::WireError::TrailingBytes => Self::TrailingBytes,
            wire::WireError::PayloadTooLarge { actual, limit } => Self::PayloadTooLarge {
                actual: actual as u64,
                limit: limit as u64,
            },
            wire::WireError::InvalidRoute => Self::InvalidRoute,
            wire::WireError::CompressionError => Self::CompressionError,
            wire::WireError::DecompressionRatioExceeded {
                declared,
                compressed,
                max_ratio,
            } => Self::DecompressionRatioExceeded {
                declared: declared as u64,
                compressed: compressed as u64,
                max_ratio: max_ratio as u64,
            },
            wire::WireError::DecompressionSizeMismatch { declared, actual } => {
                Self::DecompressionSizeMismatch {
                    declared: declared as u64,
                    actual: actual as u64,
                }
            }
        }
    }
}

/// Preserved wire encoding for decoded packets so signature verification and
/// relay re-encoding reproduce the originator's exact preimage.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum WirePayloadEncoding {
    Uncompressed,
    Compressed { bytes: Vec<u8> },
}

impl From<wire::WirePayloadEncoding> for WirePayloadEncoding {
    fn from(value: wire::WirePayloadEncoding) -> Self {
        match value {
            wire::WirePayloadEncoding::Uncompressed => Self::Uncompressed,
            wire::WirePayloadEncoding::Compressed(bytes) => Self::Compressed { bytes },
        }
    }
}

impl From<WirePayloadEncoding> for wire::WirePayloadEncoding {
    fn from(value: WirePayloadEncoding) -> Self {
        match value {
            WirePayloadEncoding::Uncompressed => Self::Uncompressed,
            WirePayloadEncoding::Compressed { bytes } => Self::Compressed(bytes),
        }
    }
}

/// Result of inspecting a buffered wire prefix without decoding or decompressing.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FrameLengthCheck {
    Incomplete,
    Invalid,
    Length { total_bytes: u64 },
}

impl From<wire::FrameLengthCheck> for FrameLengthCheck {
    fn from(value: wire::FrameLengthCheck) -> Self {
        match value {
            wire::FrameLengthCheck::Incomplete => Self::Incomplete,
            wire::FrameLengthCheck::Invalid => Self::Invalid,
            wire::FrameLengthCheck::Length(n) => Self::Length {
                total_bytes: n as u64,
            },
        }
    }
}

/// Configurable receive-side admission limits for `decode_packet_with_limits`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DecodeLimits {
    pub max_media_payload_bytes: u64,
    pub max_media_deflate_ratio: u64,
}

impl From<DecodeLimits> for wire::DecodeLimits {
    fn from(value: DecodeLimits) -> Self {
        Self {
            max_media_payload_bytes: value.max_media_payload_bytes as usize,
            max_media_deflate_ratio: value.max_media_deflate_ratio as usize,
        }
    }
}

impl From<wire::DecodeLimits> for DecodeLimits {
    fn from(value: wire::DecodeLimits) -> Self {
        Self {
            max_media_payload_bytes: value.max_media_payload_bytes as u64,
            max_media_deflate_ratio: value.max_media_deflate_ratio as u64,
        }
    }
}

/// Canonical outer BitChat wire packet.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BitchatPacket {
    pub version: u8,
    pub packet_type: u8,
    pub sender_id: Vec<u8>,
    pub recipient_id: Option<Vec<u8>>,
    pub timestamp: u64,
    pub payload: Vec<u8>,
    pub signature: Option<Vec<u8>>,
    pub ttl: u8,
    pub route: Option<Vec<Vec<u8>>>,
    pub is_rsr: bool,
    pub wire_payload: Option<WirePayloadEncoding>,
}

impl From<wire::BitchatPacket> for BitchatPacket {
    fn from(p: wire::BitchatPacket) -> Self {
        Self {
            version: p.version,
            packet_type: p.packet_type,
            sender_id: p.sender_id,
            recipient_id: p.recipient_id,
            timestamp: p.timestamp,
            payload: p.payload,
            signature: p.signature,
            ttl: p.ttl,
            route: p.route,
            is_rsr: p.is_rsr,
            wire_payload: p.wire_payload.map(Into::into),
        }
    }
}

impl From<BitchatPacket> for wire::BitchatPacket {
    fn from(p: BitchatPacket) -> Self {
        Self {
            version: p.version,
            packet_type: p.packet_type,
            sender_id: p.sender_id,
            recipient_id: p.recipient_id,
            timestamp: p.timestamp,
            payload: p.payload,
            signature: p.signature,
            ttl: p.ttl,
            route: p.route,
            is_rsr: p.is_rsr,
            wire_payload: p.wire_payload.map(Into::into),
        }
    }
}

/// Version string of the compiled `bitchat-core` crate.
#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Canonical strict receive-side limits (matches iOS `PacketPayloadLimits`).
#[uniffi::export]
pub fn canonical_decode_limits() -> DecodeLimits {
    wire::DecodeLimits::canonical().into()
}

/// Transitional receive-side limits matching legacy `bitchat-android` contract tests.
#[uniffi::export]
pub fn android_compat_decode_limits() -> DecodeLimits {
    wire::DecodeLimits::android_compat().into()
}

/// Encode a `BitchatPacket` to canonical wire bytes (optionally PKCS#7 padded).
#[uniffi::export]
pub fn encode_packet(packet: BitchatPacket, padding: bool) -> Result<Vec<u8>, WireError> {
    let inner: wire::BitchatPacket = packet.into();
    wire::encode(&inner, padding).map_err(Into::into)
}

/// Decode a wire frame using canonical strict limits.
#[uniffi::export]
pub fn decode_packet(data: Vec<u8>) -> Result<BitchatPacket, WireError> {
    wire::decode(&data).map(Into::into).map_err(Into::into)
}

/// Decode a wire frame using explicit `DecodeLimits`.
#[uniffi::export]
pub fn decode_packet_with_limits(
    data: Vec<u8>,
    limits: DecodeLimits,
) -> Result<BitchatPacket, WireError> {
    let inner_limits: wire::DecodeLimits = limits.into();
    wire::decode_with_limits(&data, &inner_limits)
        .map(Into::into)
        .map_err(Into::into)
}

/// Compute the expected unpadded frame length from a wire buffer prefix.
#[uniffi::export]
pub fn expected_frame_length(data: Vec<u8>) -> FrameLengthCheck {
    wire::expected_frame_length(&data).into()
}

/// Canonical Ed25519 signing preimage (no signature, TTL=0, isRSR=false, legacy block padding).
#[uniffi::export]
pub fn encode_packet_for_signing(packet: BitchatPacket) -> Result<Vec<u8>, WireError> {
    let inner: wire::BitchatPacket = packet.into();
    inner.encode_for_signing().map_err(Into::into)
}

/// Preimages accepted when verifying a packet signature (canonical first, plus legacy iOS 2.0/2.1 wire-padded variant when distinct).
#[uniffi::export]
pub fn signing_preimages_for_verification(
    packet: BitchatPacket,
) -> Result<Vec<Vec<u8>>, WireError> {
    let inner: wire::BitchatPacket = packet.into();
    inner.signing_preimages_for_verification().map_err(Into::into)
}

/// Deterministic 16-byte sync packet ID: `SHA-256(type | sender_id | timestamp_be | payload)[..16]`.
#[uniffi::export]
pub fn compute_packet_id(packet: BitchatPacket) -> Vec<u8> {
    let inner: wire::BitchatPacket = packet.into();
    wire::compute_packet_id(&inner).to_vec()
}

/// Total payload bytes retained in memory by a decoded packet (payload + preserved compressed wire bytes).
#[uniffi::export]
pub fn retained_payload_bytes(packet: BitchatPacket) -> u64 {
    let inner: wire::BitchatPacket = packet.into();
    inner.retained_payload_bytes() as u64
}

/// Canonical per-type decoded payload cap in bytes.
#[uniffi::export]
pub fn max_payload_bytes_for_type(packet_type: u8) -> u64 {
    wire::max_payload_bytes(packet_type) as u64
}

/// Canonical per-type encoded frame cap (including padding and overhead) in bytes.
#[uniffi::export]
pub fn max_frame_bytes_for_type(packet_type: u8) -> u64 {
    wire::max_frame_bytes(packet_type) as u64
}

/// Canonical per-type max DEFLATE expansion ratio.
#[uniffi::export]
pub fn max_deflate_ratio_for_type(packet_type: u8) -> u64 {
    wire::max_deflate_ratio(packet_type) as u64
}

/// Optimal wire block size for PKCS#7 padding (256-byte stride up to 2048).
#[uniffi::export]
pub fn optimal_wire_block_size(data_size: u64) -> u64 {
    wire::optimal_block_size(data_size as usize) as u64
}

/// Legacy block size for Ed25519 signing preimages.
#[uniffi::export]
pub fn signing_block_size(data_size: u64) -> u64 {
    wire::signing_block_size(data_size as usize) as u64
}

/// Pad bytes with PKCS#7-style padding to `target_size`.
#[uniffi::export]
pub fn pad_pkcs7(data: Vec<u8>, target_size: u64) -> Vec<u8> {
    wire::pad(&data, target_size as usize)
}

/// Strip valid PKCS#7-style padding (or return `data` unchanged).
#[uniffi::export]
pub fn unpad_pkcs7(data: Vec<u8>) -> Vec<u8> {
    wire::unpad(&data)
}

/// Human-readable canonical name for a known `MessageType` byte, if registered.
#[uniffi::export]
pub fn message_type_description(packet_type: u8) -> Option<String> {
    wire::MessageType::from_u8(packet_type).map(|t| t.description().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_roundtrip_preserves_fields() {
        let packet = BitchatPacket {
            version: 2,
            packet_type: 0x02,
            sender_id: vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            recipient_id: Some(vec![0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00]),
            timestamp: 1_764_460_800_000,
            payload: b"hello from uniffi".to_vec(),
            signature: None,
            ttl: 7,
            route: Some(vec![vec![0xaa; 8]]),
            is_rsr: true,
            wire_payload: None,
        };

        let encoded = encode_packet(packet.clone(), true).expect("encode");
        let decoded = decode_packet(encoded).expect("decode");
        assert_eq!(decoded.version, 2);
        assert_eq!(decoded.payload, packet.payload);
        assert!(decoded.is_rsr);
        assert_eq!(decoded.route, packet.route);
        assert_eq!(
            compute_packet_id(packet),
            compute_packet_id(decoded.clone())
        );
        assert_eq!(message_type_description(0x2C).as_deref(), Some("announceV2"));
    }
}
