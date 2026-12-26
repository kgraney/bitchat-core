use sha2::{Digest, Sha256};

use crate::compression;
use crate::error::WireError;
use crate::limits::{
    self, DecodeLimits, FLAGS_OFFSET, RECIPIENT_ID_SIZE, SENDER_ID_SIZE, SIGNATURE_SIZE,
    V1_HEADER_SIZE, V2_HEADER_SIZE,
};
use crate::padding;

pub mod flags {
    pub const HAS_RECIPIENT: u8 = 0x01;
    pub const HAS_SIGNATURE: u8 = 0x02;
    pub const IS_COMPRESSED: u8 = 0x04;
    pub const HAS_ROUTE: u8 = 0x08;
    pub const IS_RSR: u8 = 0x10;
}

/// Payload encoding observed on the wire when a packet is decoded.
///
/// Retaining the received wire encoding guarantees that signature verification
/// and relay re-encoding reproduce the originator's exact preimage even across
/// differing DEFLATE encoders or compression heuristics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WirePayloadEncoding {
    Uncompressed,
    Compressed(Vec<u8>),
}

/// Result of inspecting a buffered wire prefix without decoding or decompressing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameLengthCheck {
    Incomplete,
    Invalid,
    Length(usize),
}

/// Outer wire packet shared by all BitChat transports (BLE, Wi-Fi Aware, Nostr bridge, LoRa).
#[derive(Debug, Clone, PartialEq, Eq)]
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

impl BitchatPacket {
    /// Total payload bytes retained in memory, including any preserved compressed
    /// wire bytes alongside the decoded `payload`.
    pub fn retained_payload_bytes(&self) -> usize {
        match &self.wire_payload {
            Some(WirePayloadEncoding::Compressed(compressed)) => {
                self.payload.len() + compressed.len()
            }
            Some(WirePayloadEncoding::Uncompressed) | None => self.payload.len(),
        }
    }

    /// Encode this packet to binary wire format (optionally PKCS#7 padded).
    pub fn encode(&self, apply_padding: bool) -> Result<Vec<u8>, WireError> {
        encode(self, apply_padding)
    }

    /// Canonical binary preimage for Ed25519 signing (no signature, TTL=0, isRSR=false,
    /// padded with legacy `signing_block_size`).
    pub fn encode_for_signing(&self) -> Result<Vec<u8>, WireError> {
        let mut preimage = self.unsigned_encoding()?;
        let target = padding::signing_block_size(preimage.len());
        padding::pad_in_place(&mut preimage, target);
        Ok(preimage)
    }

    /// Preimages a verifier accepts.
    ///
    /// Returns the canonical legacy-padded preimage first, plus the wire-padded
    /// preimage signed by iOS 2.0.0 / 2.1.0 when the two block sizes differ.
    pub fn signing_preimages_for_verification(&self) -> Result<Vec<Vec<u8>>, WireError> {
        let mut signing_preimage = self.unsigned_encoding()?;
        let unpadded_len = signing_preimage.len();
        let signing_size = padding::signing_block_size(unpadded_len);
        let wire_size = padding::optimal_block_size(unpadded_len);

        if signing_size == wire_size {
            padding::pad_in_place(&mut signing_preimage, signing_size);
            return Ok(vec![signing_preimage]);
        }

        let mut wire_preimage = signing_preimage.clone();
        padding::pad_in_place(&mut signing_preimage, signing_size);
        padding::pad_in_place(&mut wire_preimage, wire_size);

        if wire_preimage.len() == signing_preimage.len() {
            Ok(vec![signing_preimage])
        } else {
            Ok(vec![signing_preimage, wire_preimage])
        }
    }

    /// Deterministic 16-byte packet ID used for gossip sync membership:
    /// `SHA-256(type || sender_id || timestamp_be || payload)[0..16]`.
    pub fn compute_packet_id(&self) -> [u8; 16] {
        compute_packet_id(self)
    }

    fn unsigned_encoding(&self) -> Result<Vec<u8>, WireError> {
        let unsigned = BitchatPacket {
            version: self.version,
            packet_type: self.packet_type,
            sender_id: self.sender_id.clone(),
            recipient_id: self.recipient_id.clone(),
            timestamp: self.timestamp,
            payload: self.payload.clone(),
            signature: None,
            ttl: 0,
            route: self.route.clone(),
            is_rsr: false,
            wire_payload: self.wire_payload.clone(),
        };
        encode(&unsigned, false)
    }
}

pub const fn header_size(version: u8) -> Option<usize> {
    match version {
        1 => Some(V1_HEADER_SIZE),
        2 => Some(V2_HEADER_SIZE),
        _ => None,
    }
}

const fn length_field_size(version: u8) -> usize {
    if version == 2 {
        4
    } else {
        2
    }
}

/// Deterministic 16-byte sync packet ID: `SHA-256(type | sender_id | timestamp_be | payload)[..16]`.
pub fn compute_packet_id(packet: &BitchatPacket) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update([packet.packet_type]);
    hasher.update(&packet.sender_id);
    hasher.update(packet.timestamp.to_be_bytes());
    hasher.update(&packet.payload);
    let digest = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

/// Inspect a buffered wire prefix and return the expected total unpadded frame length
/// without decoding or decompressing the payload.
pub fn expected_frame_length(data: &[u8]) -> FrameLengthCheck {
    if data.len() < V1_HEADER_SIZE + SENDER_ID_SIZE {
        return FrameLengthCheck::Incomplete;
    }
    let version = data[0];
    let Some(hdr_size) = header_size(version) else {
        return FrameLengthCheck::Invalid;
    };
    let frame_prefix = hdr_size + SENDER_ID_SIZE;
    if data.len() < frame_prefix {
        return FrameLengthCheck::Incomplete;
    }

    let flag_bits = data[FLAGS_OFFSET];
    let has_recipient = (flag_bits & flags::HAS_RECIPIENT) != 0;
    let has_signature = (flag_bits & flags::HAS_SIGNATURE) != 0;
    let is_compressed = (flag_bits & flags::IS_COMPRESSED) != 0;
    let has_route = version >= 2 && (flag_bits & flags::HAS_ROUTE) != 0;

    let len_start = FLAGS_OFFSET + 1;
    let payload_length: usize = if version == 2 {
        u32::from_be_bytes([
            data[len_start],
            data[len_start + 1],
            data[len_start + 2],
            data[len_start + 3],
        ]) as usize
    } else {
        u16::from_be_bytes([data[len_start], data[len_start + 1]]) as usize
    };

    if is_compressed && payload_length < length_field_size(version) {
        return FrameLengthCheck::Invalid;
    }

    let mut required = frame_prefix + if has_recipient { RECIPIENT_ID_SIZE } else { 0 };
    if has_route {
        if data.len() <= required {
            return FrameLengthCheck::Incomplete;
        }
        let route_count = data[required] as usize;
        required += 1 + route_count * SENDER_ID_SIZE;
    }

    let Some(with_payload) = required.checked_add(payload_length) else {
        return FrameLengthCheck::Invalid;
    };
    let Some(total) = with_payload.checked_add(if has_signature { SIGNATURE_SIZE } else { 0 })
    else {
        return FrameLengthCheck::Invalid;
    };
    if total == 0 {
        return FrameLengthCheck::Invalid;
    }
    FrameLengthCheck::Length(total)
}

/// Encode `packet` into canonical wire bytes (optionally PKCS#7 padded).
pub fn encode(packet: &BitchatPacket, apply_padding: bool) -> Result<Vec<u8>, WireError> {
    let version = packet.version;
    let Some(hdr_size) = header_size(version) else {
        return Err(WireError::InvalidVersion(version));
    };

    let max_representable: usize = if version == 2 {
        u32::MAX as usize
    } else {
        u16::MAX as usize
    };

    let mut wire_payload_bytes: &[u8] = &packet.payload;
    let owned_compressed: Vec<u8>;
    let mut is_compressed = false;
    let mut original_payload_size: Option<usize> = None;

    match &packet.wire_payload {
        Some(WirePayloadEncoding::Compressed(compressed)) => {
            if compressed.is_empty() {
                return Err(WireError::CompressionError);
            }
            if packet.payload.len() > max_representable {
                return Err(WireError::PayloadTooLarge {
                    actual: packet.payload.len(),
                    limit: max_representable,
                });
            }
            original_payload_size = Some(packet.payload.len());
            wire_payload_bytes = compressed.as_slice();
            is_compressed = true;
        }
        Some(WirePayloadEncoding::Uncompressed) => {}
        None => {
            if compression::should_compress(&packet.payload)
                && packet.payload.len() <= max_representable
            {
                let max_ratio = limits::max_deflate_ratio(packet.packet_type);
                let length_field_bytes = length_field_size(version);
                if let Some(compressed) = compression::compress(&packet.payload) {
                    let saves_bytes = compressed
                        .len()
                        .checked_add(length_field_bytes)
                        .is_some_and(|total| total < packet.payload.len());
                    let within_ratio = match compressed.len().checked_mul(max_ratio) {
                        Some(max_allowed) => packet.payload.len() <= max_allowed,
                        None => true,
                    };
                    if saves_bytes && within_ratio {
                        owned_compressed = compressed;
                        original_payload_size = Some(packet.payload.len());
                        wire_payload_bytes = owned_compressed.as_slice();
                        is_compressed = true;
                    }
                }
            }
        }
    }

    let length_field_bytes = length_field_size(version);

    // Source route is only supported for v2+ packets.
    let route_hops: &[Vec<u8>] = if version >= 2 {
        packet.route.as_deref().unwrap_or(&[])
    } else {
        &[]
    };
    let has_route = !route_hops.is_empty();
    if has_route {
        if route_hops.len() > u8::MAX as usize {
            return Err(WireError::InvalidRoute);
        }
        if route_hops.iter().any(|hop| hop.is_empty()) {
            return Err(WireError::InvalidRoute);
        }
    }

    let route_len = if has_route {
        1 + route_hops.len() * SENDER_ID_SIZE
    } else {
        0
    };
    let original_size_field_bytes = if is_compressed { length_field_bytes } else { 0 };
    let payload_data_size = wire_payload_bytes
        .len()
        .checked_add(original_size_field_bytes)
        .ok_or(WireError::PayloadTooLarge {
            actual: usize::MAX,
            limit: max_representable,
        })?;

    if payload_data_size > max_representable {
        return Err(WireError::PayloadTooLarge {
            actual: payload_data_size,
            limit: max_representable,
        });
    }

    let recipient_len = if packet.recipient_id.is_some() {
        RECIPIENT_ID_SIZE
    } else {
        0
    };
    let sig_bytes = match packet.signature.as_deref() {
        Some(s) if s.len() == SIGNATURE_SIZE => Some(s),
        Some(_) => {
            return Err(WireError::InvalidPayload(
                "signature must be exactly 64 bytes",
            ));
        }
        None => None,
    };
    let sig_len = sig_bytes.map_or(0, |s| s.len());

    let unpadded_size =
        hdr_size + SENDER_ID_SIZE + recipient_len + route_len + payload_data_size + sig_len;
    let mut out = Vec::with_capacity(unpadded_size + 255);

    out.push(version);
    out.push(packet.packet_type);
    out.push(packet.ttl);
    out.extend_from_slice(&packet.timestamp.to_be_bytes());

    let mut flag_bits: u8 = 0;
    if packet.recipient_id.is_some() {
        flag_bits |= flags::HAS_RECIPIENT;
    }
    if packet.signature.is_some() {
        flag_bits |= flags::HAS_SIGNATURE;
    }
    if is_compressed {
        flag_bits |= flags::IS_COMPRESSED;
    }
    if has_route && version >= 2 {
        flag_bits |= flags::HAS_ROUTE;
    }
    if packet.is_rsr {
        flag_bits |= flags::IS_RSR;
    }
    out.push(flag_bits);

    if version == 2 {
        out.extend_from_slice(&(payload_data_size as u32).to_be_bytes());
    } else {
        out.extend_from_slice(&(payload_data_size as u16).to_be_bytes());
    }

    append_fixed_id(&mut out, &packet.sender_id, SENDER_ID_SIZE);

    if let Some(recipient_id) = &packet.recipient_id {
        append_fixed_id(&mut out, recipient_id, RECIPIENT_ID_SIZE);
    }

    if has_route {
        out.push(route_hops.len() as u8);
        for hop in route_hops {
            append_fixed_id(&mut out, hop, SENDER_ID_SIZE);
        }
    }

    if let Some(orig_size) = original_payload_size {
        if version == 2 {
            out.extend_from_slice(&(orig_size as u32).to_be_bytes());
        } else {
            out.extend_from_slice(&(orig_size as u16).to_be_bytes());
        }
    }
    out.extend_from_slice(wire_payload_bytes);

    if let Some(sig) = sig_bytes {
        out.extend_from_slice(sig);
    }

    if apply_padding {
        let optimal = padding::optimal_block_size(out.len());
        padding::pad_in_place(&mut out, optimal);
    }

    Ok(out)
}

fn append_fixed_id(out: &mut Vec<u8>, id: &[u8], fixed_len: usize) {
    let copy_len = id.len().min(fixed_len);
    out.extend_from_slice(&id[..copy_len]);
    if copy_len < fixed_len {
        out.resize(out.len() + (fixed_len - copy_len), 0);
    }
}

/// Decode a wire frame using the canonical strict `DecodeLimits`.
pub fn decode(data: &[u8]) -> Result<BitchatPacket, WireError> {
    decode_with_limits(data, &DecodeLimits::canonical())
}

/// Decode a wire frame using explicit `DecodeLimits`.
///
/// Tries decoding `data` as-is first (for unpadded frames), then retries after
/// validating and stripping PKCS#7 padding if present.
pub fn decode_with_limits(data: &[u8], limits: &DecodeLimits) -> Result<BitchatPacket, WireError> {
    match decode_core(data, limits) {
        Ok(pkt) => Ok(pkt),
        Err(first_err) => {
            if let Some(unpadded_len) = padding::unpadded_count(data) {
                decode_core(&data[..unpadded_len], limits)
            } else {
                Err(first_err)
            }
        }
    }
}

fn decode_core(raw: &[u8], limits: &DecodeLimits) -> Result<BitchatPacket, WireError> {
    let valid_len = raw.len();
    if valid_len < V1_HEADER_SIZE + SENDER_ID_SIZE {
        return Err(WireError::TruncatedFrame);
    }

    let version = raw[0];
    let Some(hdr_size) = header_size(version) else {
        return Err(WireError::InvalidVersion(version));
    };
    let length_field_bytes = length_field_size(version);
    if valid_len < hdr_size + SENDER_ID_SIZE {
        return Err(WireError::TruncatedFrame);
    }

    let packet_type = raw[1];
    let ttl = raw[2];
    let timestamp = u64::from_be_bytes(raw[3..11].try_into().unwrap());
    let flag_bits = raw[FLAGS_OFFSET];

    let has_recipient = (flag_bits & flags::HAS_RECIPIENT) != 0;
    let has_signature = (flag_bits & flags::HAS_SIGNATURE) != 0;
    let is_compressed = (flag_bits & flags::IS_COMPRESSED) != 0;
    let has_route = version >= 2 && (flag_bits & flags::HAS_ROUTE) != 0;
    let is_rsr = (flag_bits & flags::IS_RSR) != 0;

    let (payload_length, mut offset): (usize, usize) = if version == 2 {
        (
            u32::from_be_bytes(raw[12..16].try_into().unwrap()) as usize,
            V2_HEADER_SIZE,
        )
    } else {
        (
            u16::from_be_bytes(raw[12..14].try_into().unwrap()) as usize,
            V1_HEADER_SIZE,
        )
    };

    let framed_cap = limits.max_framed_payload_length();
    if payload_length > framed_cap {
        return Err(WireError::PayloadTooLarge {
            actual: payload_length,
            limit: framed_cap,
        });
    }

    if offset + SENDER_ID_SIZE > valid_len {
        return Err(WireError::TruncatedFrame);
    }
    let sender_id = raw[offset..offset + SENDER_ID_SIZE].to_vec();
    offset += SENDER_ID_SIZE;

    let recipient_id = if has_recipient {
        if offset + RECIPIENT_ID_SIZE > valid_len {
            return Err(WireError::TruncatedFrame);
        }
        let id = raw[offset..offset + RECIPIENT_ID_SIZE].to_vec();
        offset += RECIPIENT_ID_SIZE;
        Some(id)
    } else {
        None
    };

    let route = if has_route {
        if offset >= valid_len {
            return Err(WireError::TruncatedFrame);
        }
        let route_count = raw[offset] as usize;
        offset += 1;
        if route_count > 0 {
            let route_bytes = route_count
                .checked_mul(SENDER_ID_SIZE)
                .ok_or(WireError::InvalidRoute)?;
            if offset
                .checked_add(route_bytes)
                .is_none_or(|end| end > valid_len)
            {
                return Err(WireError::TruncatedFrame);
            }
            let mut hops = Vec::with_capacity(route_count);
            for _ in 0..route_count {
                hops.push(raw[offset..offset + SENDER_ID_SIZE].to_vec());
                offset += SENDER_ID_SIZE;
            }
            Some(hops)
        } else {
            None
        }
    } else {
        None
    };

    let sig_len = if has_signature { SIGNATURE_SIZE } else { 0 };
    let expected_end = offset
        .checked_add(payload_length)
        .and_then(|end| end.checked_add(sig_len))
        .ok_or(WireError::TruncatedFrame)?;
    if expected_end > valid_len {
        return Err(WireError::TruncatedFrame);
    }
    if expected_end < valid_len {
        return Err(WireError::TrailingBytes);
    }

    let max_payload_size = limits.max_payload_bytes(packet_type);
    let (payload, wire_payload) = if is_compressed {
        if payload_length < length_field_bytes {
            return Err(WireError::InvalidHeader);
        }
        if offset
            .checked_add(payload_length)
            .is_none_or(|end| end > valid_len)
        {
            return Err(WireError::TruncatedFrame);
        }

        let original_size: usize = if version == 2 {
            let v = u32::from_be_bytes(raw[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            v
        } else {
            let v = u16::from_be_bytes(raw[offset..offset + 2].try_into().unwrap()) as usize;
            offset += 2;
            v
        };

        if original_size == 0 || original_size > max_payload_size {
            return Err(WireError::PayloadTooLarge {
                actual: original_size,
                limit: max_payload_size,
            });
        }

        let compressed_size = payload_length - length_field_bytes;
        if compressed_size == 0 {
            return Err(WireError::CompressionError);
        }
        if compressed_size > max_payload_size {
            return Err(WireError::PayloadTooLarge {
                actual: compressed_size,
                limit: max_payload_size,
            });
        }

        let ratio_cap = limits.max_deflate_ratio(packet_type);
        let max_allowed = compressed_size.saturating_mul(ratio_cap);
        if original_size > max_allowed {
            return Err(WireError::DecompressionRatioExceeded {
                declared: original_size,
                compressed: compressed_size,
                max_ratio: ratio_cap,
            });
        }

        let compressed_slice = &raw[offset..offset + compressed_size];
        let decompressed = compression::decompress_exact(compressed_slice, original_size)?;
        let compressed_bytes = compressed_slice.to_vec();
        offset += compressed_size;

        (
            decompressed,
            WirePayloadEncoding::Compressed(compressed_bytes),
        )
    } else {
        if payload_length > max_payload_size {
            return Err(WireError::PayloadTooLarge {
                actual: payload_length,
                limit: max_payload_size,
            });
        }
        if offset
            .checked_add(payload_length)
            .is_none_or(|end| end > valid_len)
        {
            return Err(WireError::TruncatedFrame);
        }
        let payload_bytes = raw[offset..offset + payload_length].to_vec();
        offset += payload_length;
        (payload_bytes, WirePayloadEncoding::Uncompressed)
    };

    let signature = if has_signature {
        if offset
            .checked_add(SIGNATURE_SIZE)
            .is_none_or(|end| end > valid_len)
        {
            return Err(WireError::TruncatedFrame);
        }
        let sig = raw[offset..offset + SIGNATURE_SIZE].to_vec();
        offset += SIGNATURE_SIZE;
        Some(sig)
    } else {
        None
    };

    if offset != valid_len {
        return Err(WireError::TrailingBytes);
    }

    Ok(BitchatPacket {
        version,
        packet_type,
        sender_id,
        recipient_id,
        timestamp,
        payload,
        signature,
        ttl,
        route,
        is_rsr,
        wire_payload: Some(wire_payload),
    })
}
