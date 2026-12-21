use bitchat_wire::{
    decode as decode_wire_packet, encode as encode_wire_packet, short_peer_id_bytes, BitchatPacket,
    MessageType, NoisePayload, NoisePayloadType, PrivateMessagePacket,
};

use crate::error::NostrError;
use crate::keys::random_bytes;
use crate::legacy_v2::{decode_base64url_lenient, encode_base64url};

pub const BITCHAT_EMBEDDED_PREFIX: &str = "bitchat1:";
pub const EMBEDDED_DEFAULT_TTL: u8 = 7;

/// Encode a directed private message as a `bitchat1:<base64url>` BitChat packet for Nostr DMs.
///
/// `recipient_peer_id_hex` may be either an 8-byte (16 hex char) short peer ID or a
/// 32-byte (64 hex char) Noise static public key (automatically hashed to its 8-byte short ID).
pub fn encode_pm_for_nostr(
    content: &str,
    message_id: &str,
    recipient_peer_id_hex: &str,
    sender_peer_id_hex: &str,
    timestamp_millis: u64,
    allow_extended_content: bool,
) -> Result<String, NostrError> {
    let pm = PrivateMessagePacket {
        message_id: message_id.to_string(),
        content: content.to_string(),
    };
    let tlv = pm
        .encode(allow_extended_content)
        .map_err(|_| NostrError::InvalidEmbeddedPayload("private message exceeds wire limit"))?;

    let payload = NoisePayload {
        payload_type: NoisePayloadType::PrivateMessage,
        data: tlv,
    }
    .encode();

    let sender_id = normalize_peer_id_bytes(sender_peer_id_hex)?;
    let recipient_id = normalize_peer_id_bytes(recipient_peer_id_hex)?;

    encode_embedded_packet(BitchatPacket {
        version: 1,
        packet_type: MessageType::NoiseEncrypted.as_u8(),
        sender_id,
        recipient_id: Some(recipient_id),
        timestamp: timestamp_millis,
        payload,
        signature: None,
        ttl: EMBEDDED_DEFAULT_TTL,
        route: None,
        is_rsr: false,
        wire_payload: None,
    })
}

/// Encode a geohash (recipient-less) private message as `bitchat1:<base64url>`.
///
/// Always populates `sender_id` with 8 fresh OS CSPRNG bytes — never the device's stable
/// mesh peer ID — so geohash personas remain unlinkable to the device.
pub fn encode_pm_for_nostr_no_recipient(
    content: &str,
    message_id: &str,
    timestamp_millis: u64,
    allow_extended_content: bool,
) -> Result<String, NostrError> {
    let pm = PrivateMessagePacket {
        message_id: message_id.to_string(),
        content: content.to_string(),
    };
    let tlv = pm
        .encode(allow_extended_content)
        .map_err(|_| NostrError::InvalidEmbeddedPayload("private message exceeds wire limit"))?;

    let payload = NoisePayload {
        payload_type: NoisePayloadType::PrivateMessage,
        data: tlv,
    }
    .encode();

    let mut unlinkable_sender = [0u8; 8];
    random_bytes(&mut unlinkable_sender)?;

    encode_embedded_packet(BitchatPacket {
        version: 1,
        packet_type: MessageType::NoiseEncrypted.as_u8(),
        sender_id: unlinkable_sender.to_vec(),
        recipient_id: None,
        timestamp: timestamp_millis,
        payload,
        signature: None,
        ttl: EMBEDDED_DEFAULT_TTL,
        route: None,
        is_rsr: false,
        wire_payload: None,
    })
}

/// Encode a directed delivery or read ack as `bitchat1:<base64url>`.
pub fn encode_ack_for_nostr(
    ack_type: NoisePayloadType,
    message_id: &str,
    recipient_peer_id_hex: &str,
    sender_peer_id_hex: &str,
    timestamp_millis: u64,
) -> Result<String, NostrError> {
    if !matches!(
        ack_type,
        NoisePayloadType::Delivered | NoisePayloadType::ReadReceipt
    ) {
        return Err(NostrError::InvalidEmbeddedPayload(
            "ack_type must be Delivered or ReadReceipt",
        ));
    }

    let payload = NoisePayload {
        payload_type: ack_type,
        data: message_id.as_bytes().to_vec(),
    }
    .encode();

    let sender_id = normalize_peer_id_bytes(sender_peer_id_hex)?;
    let recipient_id = normalize_peer_id_bytes(recipient_peer_id_hex)?;

    encode_embedded_packet(BitchatPacket {
        version: 1,
        packet_type: MessageType::NoiseEncrypted.as_u8(),
        sender_id,
        recipient_id: Some(recipient_id),
        timestamp: timestamp_millis,
        payload,
        signature: None,
        ttl: EMBEDDED_DEFAULT_TTL,
        route: None,
        is_rsr: false,
        wire_payload: None,
    })
}

/// Encode a recipient-less geohash delivery or read ack as `bitchat1:<base64url>`
/// with 8 fresh random bytes in `sender_id`.
pub fn encode_ack_for_nostr_no_recipient(
    ack_type: NoisePayloadType,
    message_id: &str,
    timestamp_millis: u64,
) -> Result<String, NostrError> {
    if !matches!(
        ack_type,
        NoisePayloadType::Delivered | NoisePayloadType::ReadReceipt
    ) {
        return Err(NostrError::InvalidEmbeddedPayload(
            "ack_type must be Delivered or ReadReceipt",
        ));
    }

    let payload = NoisePayload {
        payload_type: ack_type,
        data: message_id.as_bytes().to_vec(),
    }
    .encode();

    let mut unlinkable_sender = [0u8; 8];
    random_bytes(&mut unlinkable_sender)?;

    encode_embedded_packet(BitchatPacket {
        version: 1,
        packet_type: MessageType::NoiseEncrypted.as_u8(),
        sender_id: unlinkable_sender.to_vec(),
        recipient_id: None,
        timestamp: timestamp_millis,
        payload,
        signature: None,
        ttl: EMBEDDED_DEFAULT_TTL,
        route: None,
        is_rsr: false,
        wire_payload: None,
    })
}

/// Decode a `bitchat1:<base64url>` string back into a `BitchatPacket`.
pub fn decode_embedded_bitchat(embedded: &str) -> Result<BitchatPacket, NostrError> {
    let Some(b64) = embedded.strip_prefix(BITCHAT_EMBEDDED_PREFIX) else {
        return Err(NostrError::InvalidEmbeddedPayload(
            "missing bitchat1: prefix",
        ));
    };
    let bytes = decode_base64url_lenient(b64)?;
    decode_wire_packet(&bytes)
        .map_err(|_| NostrError::InvalidEmbeddedPayload("invalid embedded BitchatPacket"))
}

fn encode_embedded_packet(packet: BitchatPacket) -> Result<String, NostrError> {
    let bytes = encode_wire_packet(&packet, true)
        .map_err(|_| NostrError::InvalidEmbeddedPayload("failed to encode BitchatPacket"))?;
    Ok(format!(
        "{BITCHAT_EMBEDDED_PREFIX}{}",
        encode_base64url(&bytes)
    ))
}

fn normalize_peer_id_bytes(hex_str: &str) -> Result<Vec<u8>, NostrError> {
    let cleaned = hex_str
        .strip_prefix("noise:")
        .or_else(|| hex_str.strip_prefix("mesh:"))
        .unwrap_or(hex_str);
    let bytes = hex::decode(cleaned).map_err(|_| NostrError::InvalidHex)?;
    match bytes.len() {
        8 => Ok(bytes),
        32 => Ok(short_peer_id_bytes(&bytes).to_vec()),
        _ => Err(NostrError::InvalidEmbeddedPayload(
            "peer ID hex must be 8 bytes (short ID) or 32 bytes (Noise public key)",
        )),
    }
}
