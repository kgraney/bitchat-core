use crate::message_type::MessageType;

pub const V1_HEADER_SIZE: usize = 14;
pub const V2_HEADER_SIZE: usize = 16;
pub const SENDER_ID_SIZE: usize = 8;
pub const RECIPIENT_ID_SIZE: usize = 8;
pub const SIGNATURE_SIZE: usize = 64;
pub const FLAGS_OFFSET: usize = 11;

/// Special all-0xFF broadcast recipient ID.
pub const BROADCAST_RECIPIENT_ID: [u8; RECIPIENT_ID_SIZE] = [0xFF; RECIPIENT_ID_SIZE];

/// Centralized thresholds for Bluetooth file transfers.
pub mod file_transfer_limits {
    use super::{RECIPIENT_ID_SIZE, SENDER_ID_SIZE, SIGNATURE_SIZE, V2_HEADER_SIZE};

    /// Absolute ceiling enforced for any file payload (1 MiB).
    pub const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
    /// Voice notes ceiling (512 KiB).
    pub const MAX_VOICE_NOTE_BYTES: usize = 512 * 1024;
    /// Compressed image ceiling (512 KiB).
    pub const MAX_IMAGE_BYTES: usize = 512 * 1024;
    /// Worst-case size once TLV metadata and v2 binary packet framing are included.
    pub const MAX_FRAMED_FILE_BYTES: usize = {
        let max_metadata_bytes = (u16::MAX as usize) * 2; // fileName + mimeType TLVs
        let tlv_envelope_overhead = 18 + max_metadata_bytes;
        let binary_envelope_overhead =
            V2_HEADER_SIZE + SENDER_ID_SIZE + RECIPIENT_ID_SIZE + SIGNATURE_SIZE;
        MAX_PAYLOAD_BYTES + tlv_envelope_overhead + binary_envelope_overhead
    };

    /// Android legacy 10 MiB ceiling used during compatibility transition.
    pub const ANDROID_LEGACY_MAX_PAYLOAD_BYTES: usize = 10_485_760;

    pub const fn is_valid_payload(size: usize) -> bool {
        size <= MAX_PAYLOAD_BYTES
    }
}

/// Raw DEFLATE's theoretical expansion ceiling (~1032:1).
pub const MAX_DEFLATE_RATIO: usize = 1032;

/// Tighter expansion ceiling for media-class frames (`fileTransfer`, `noiseEncrypted`)
/// to block decompression-bomb amplification on incompressible media/ciphertext.
pub const MAX_MEDIA_DEFLATE_RATIO: usize = 32;

pub const FRAGMENT_MAX_PAYLOAD_BYTES: usize = 1_280;
pub const CONTROL_MAX_PAYLOAD_BYTES: usize = 4 * 1024;
pub const REQUEST_SYNC_MAX_PAYLOAD_BYTES: usize = 8 * 1024;
pub const ENVELOPE_MAX_PAYLOAD_BYTES: usize = 64 * 1024;
pub const TWICE_V1_FRAME_BYTES: usize = 128 * 1024;

/// Maximum non-payload overhead in a valid v2 frame (header, sender, recipient,
/// 255-hop route, 4-byte original size, signature, and 255-byte max PKCS#7 padding).
pub const MAX_FRAME_OVERHEAD_BYTES: usize = V2_HEADER_SIZE
    + SENDER_ID_SIZE
    + RECIPIENT_ID_SIZE
    + 1
    + (u8::MAX as usize) * SENDER_ID_SIZE
    + 4
    + SIGNATURE_SIZE
    + (u8::MAX as usize);

/// Configurable admission limits for `BinaryProtocol::decode_with_limits`.
///
/// `DecodeLimits::default()` matches the canonical strict rules from iOS `PacketPayloadLimits`.
/// `DecodeLimits::android_compat()` keeps Android's legacy 10 MiB media cap but shares the
/// canonical 32x media deflate ratio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeLimits {
    pub max_media_payload_bytes: usize,
    pub max_media_deflate_ratio: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_media_payload_bytes: file_transfer_limits::MAX_FRAMED_FILE_BYTES,
            max_media_deflate_ratio: MAX_MEDIA_DEFLATE_RATIO,
        }
    }
}

impl DecodeLimits {
    /// Canonical strict receive-side limits (matches iOS `PacketPayloadLimits`).
    pub const fn canonical() -> Self {
        Self {
            max_media_payload_bytes: file_transfer_limits::MAX_FRAMED_FILE_BYTES,
            max_media_deflate_ratio: MAX_MEDIA_DEFLATE_RATIO,
        }
    }

    /// Extended-size limits for callers that still accept 10 MiB media payloads. The deflate
    /// ratio stays tight: a larger size cap makes decompression-bomb amplification worse.
    pub const fn android_compat() -> Self {
        Self {
            max_media_payload_bytes: file_transfer_limits::ANDROID_LEGACY_MAX_PAYLOAD_BYTES,
            max_media_deflate_ratio: MAX_MEDIA_DEFLATE_RATIO,
        }
    }

    /// Largest decoded payload accepted for `packet_type`, compressed or uncompressed.
    pub const fn max_payload_bytes(&self, packet_type: u8) -> usize {
        match MessageType::from_u8(packet_type) {
            Some(MessageType::FileTransfer | MessageType::NoiseEncrypted) => {
                self.max_media_payload_bytes
            }
            Some(MessageType::Message | MessageType::GroupMessage) => TWICE_V1_FRAME_BYTES,
            Some(MessageType::CourierEnvelope | MessageType::NostrCarrier) => {
                ENVELOPE_MAX_PAYLOAD_BYTES
            }
            Some(MessageType::RequestSync) => REQUEST_SYNC_MAX_PAYLOAD_BYTES,
            Some(MessageType::Fragment) => FRAGMENT_MAX_PAYLOAD_BYTES,
            Some(
                MessageType::Announce
                | MessageType::AnnounceV2
                | MessageType::Leave
                | MessageType::BoardPost
                | MessageType::PrekeyBundle
                | MessageType::VoiceFrame
                | MessageType::NoiseHandshake
                | MessageType::Ping
                | MessageType::Pong,
            ) => CONTROL_MAX_PAYLOAD_BYTES,
            None => TWICE_V1_FRAME_BYTES,
        }
    }

    /// Maximum allowed DEFLATE expansion ratio (`original_size / compressed_size`).
    pub const fn max_deflate_ratio(&self, packet_type: u8) -> usize {
        match MessageType::from_u8(packet_type) {
            Some(MessageType::FileTransfer | MessageType::NoiseEncrypted) => {
                self.max_media_deflate_ratio
            }
            _ => MAX_DEFLATE_RATIO,
        }
    }

    /// Largest encoded frame (including padding) that can still decode as `packet_type`.
    pub const fn max_frame_bytes(&self, packet_type: u8) -> usize {
        self.max_payload_bytes(packet_type) + MAX_FRAME_OVERHEAD_BYTES
    }

    /// Outer header `payload_length` ceiling checked before parsing variable sections.
    pub const fn max_framed_payload_length(&self) -> usize {
        self.max_media_payload_bytes
    }
}

/// Convenience wrappers using the canonical `DecodeLimits`.
pub const fn max_payload_bytes(packet_type: u8) -> usize {
    DecodeLimits::canonical().max_payload_bytes(packet_type)
}

pub const fn max_deflate_ratio(packet_type: u8) -> usize {
    DecodeLimits::canonical().max_deflate_ratio(packet_type)
}

pub const fn max_frame_bytes(packet_type: u8) -> usize {
    DecodeLimits::canonical().max_frame_bytes(packet_type)
}
