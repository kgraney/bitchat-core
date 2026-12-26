//! Band 3 (LoRa Long-Range Off-Grid Bridge) wire framing:
//! 1. `LoRaChunkFrame` (`"BC"` magic, CRC-16/CCITT-FALSE, raw deflate compression,
//!    TTL/route-invariant `lora_stable_packet_id`, and `LoRaReassemblyBuffer` 24/240s)
//! 2. Standard AX.25 KISS TNC framing (`kiss_encode` & `KissStreamDecoder`, 512 B cap)
//! 3. Zero-dependency Meshtastic BLE Protobuf framing (`PRIVATE_APP` portnum 256)
//!
//! Matches iOS `LoRaFrameCodec.swift` byte-for-byte.

use std::collections::HashMap;
use std::io::Write;

use flate2::Compression;
use sha2::{Digest, Sha256};

use crate::compression::decompress_exact;
use crate::packet::{encode as encode_packet, BitchatPacket};

// Hardware BLE GATT UUIDs for LoRa radios
pub const MESHTASTIC_BLE_SERVICE_UUID: &str = "6BA1B218-15A8-461F-9FA8-5DCAE273EAFD";
pub const MESHTASTIC_BLE_TO_RADIO_UUID: &str = "F75C76D2-129E-4DAD-A1DD-7866124401E7";
pub const MESHTASTIC_BLE_FROM_RADIO_UUID: &str = "2C55E69E-4993-11ED-B878-0242AC120002";
pub const MESHTASTIC_BLE_FROM_NUM_UUID: &str = "ED9DA18C-A800-4F66-A670-AA7547E34453";
pub const NORDIC_UART_SERVICE_UUID: &str = "6E400001-B5A3-F393-E0A9-E50E24DCCA9E";
pub const NORDIC_UART_RX_UUID: &str = "6E400002-B5A3-F393-E0A9-E50E24DCCA9E";
pub const NORDIC_UART_TX_UUID: &str = "6E400003-B5A3-F393-E0A9-E50E24DCCA9E";

pub const LORA_CHUNK_MAGIC: [u8; 2] = [0x42, 0x43]; // "BC"
pub const LORA_CHUNK_HEADER_BYTES: usize = 11;
pub const LORA_CHUNK_PROTOCOL_VERSION: u8 = 1;
pub const LORA_CHUNK_COMPRESSED_FLAG: u8 = 0x01;
pub const LORA_CHUNK_MAX_CHUNKS: usize = 12;
pub const LORA_CHUNK_MAX_ENCODED_PACKET_BYTES: usize = 2048;

pub const LORA_REASSEMBLY_MAX_ASSEMBLIES: usize = 24;
pub const LORA_REASSEMBLY_TIMEOUT_MS: u64 = 240_000;

pub const KISS_FEND: u8 = 0xC0;
pub const KISS_FESC: u8 = 0xDB;
pub const KISS_TFEND: u8 = 0xDC;
pub const KISS_TFESC: u8 = 0xDD;
pub const KISS_CMD_DATA_FRAME: u8 = 0x00;
pub const KISS_MAX_FRAME_BYTES: usize = 512;

pub const MESHTASTIC_PRIVATE_APP_PORTNUM: u64 = 256;
pub const MESHTASTIC_BROADCAST_NODE_ADDRESS: u32 = 0xFFFF_FFFF;
pub const MESHTASTIC_MAX_PAYLOAD_BYTES: usize = 237;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LoRaRadioProtocol {
    Meshtastic,
    RnodeKiss,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LoRaRegionPreset {
    LongFast,
    MediumFast,
    ShortFast,
}

impl LoRaRegionPreset {
    pub const fn max_air_frame_bytes(self) -> usize {
        match self {
            Self::LongFast => 200,
            Self::MediumFast => 212,
            Self::ShortFast => 224,
        }
    }

    pub const fn max_frames_per_minute(self) -> usize {
        match self {
            Self::LongFast => 6,
            Self::MediumFast => 14,
            Self::ShortFast => 24,
        }
    }
}

/// CRC-16/CCITT-FALSE (`init = 0xFFFF`, `poly = 0x1021`).
pub fn lora_crc16_ccitt(data: &[u8]) -> u16 {
    lora_crc16_ccitt_update(0xFFFF, data)
}

fn lora_crc16_ccitt_update(mut crc: u16, data: &[u8]) -> u16 {
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            let mask = 0u16.wrapping_sub(crc >> 15);
            crc = (crc << 1) ^ (0x1021 & mask);
        }
    }
    crc
}

/// Compact 11-byte-header LoRa micro-fragment frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoRaChunkFrame {
    pub is_compressed: bool,
    pub packet_id: u32,
    pub chunk_index: u8,
    pub chunk_total: u8,
    pub payload: Vec<u8>,
}

impl LoRaChunkFrame {
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.chunk_total == 0
            || usize::from(self.chunk_total) > LORA_CHUNK_MAX_CHUNKS
            || self.chunk_index >= self.chunk_total
            || self.payload.is_empty()
        {
            return None;
        }
        let flags = (LORA_CHUNK_PROTOCOL_VERSION << 4)
            | if self.is_compressed {
                LORA_CHUNK_COMPRESSED_FLAG
            } else {
                0
            };
        let id_bytes = self.packet_id.to_be_bytes();
        let header = [
            LORA_CHUNK_MAGIC[0],
            LORA_CHUNK_MAGIC[1],
            flags,
            id_bytes[0],
            id_bytes[1],
            id_bytes[2],
            id_bytes[3],
            self.chunk_index,
            self.chunk_total,
        ];
        let crc = lora_crc16_ccitt_update(lora_crc16_ccitt_update(0xFFFF, &header), &self.payload);

        let mut out = Vec::with_capacity(LORA_CHUNK_HEADER_BYTES + self.payload.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&crc.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Some(out)
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() <= LORA_CHUNK_HEADER_BYTES {
            return None;
        }
        if data[0] != LORA_CHUNK_MAGIC[0] || data[1] != LORA_CHUNK_MAGIC[1] {
            return None;
        }
        let flags = data[2];
        if (flags >> 4) != LORA_CHUNK_PROTOCOL_VERSION {
            return None;
        }
        let is_compressed = (flags & LORA_CHUNK_COMPRESSED_FLAG) != 0;
        let packet_id = u32::from_be_bytes([data[3], data[4], data[5], data[6]]);
        let chunk_index = data[7];
        let chunk_total = data[8];
        if chunk_total == 0
            || usize::from(chunk_total) > LORA_CHUNK_MAX_CHUNKS
            || chunk_index >= chunk_total
        {
            return None;
        }
        let expected_crc = u16::from_be_bytes([data[9], data[10]]);
        let payload = &data[11..];
        if payload.is_empty() {
            return None;
        }
        let crc = lora_crc16_ccitt_update(lora_crc16_ccitt_update(0xFFFF, &data[..9]), payload);
        if crc != expected_crc {
            return None;
        }
        Some(Self {
            is_compressed,
            packet_id,
            chunk_index,
            chunk_total,
            payload: payload.to_vec(),
        })
    }
}

/// TTL- and route-invariant 32-bit digest for LoRa chunk assembly & BLE <-> LoRa loop prevention.
pub fn lora_stable_packet_id(packet: &BitchatPacket) -> u32 {
    let mut preimage = Vec::with_capacity(32 + packet.payload.len());
    preimage.push(packet.packet_type);
    preimage.extend_from_slice(&packet.sender_id);
    if let Some(ref rec) = packet.recipient_id {
        preimage.extend_from_slice(rec);
    }
    preimage.extend_from_slice(&packet.timestamp.to_be_bytes());
    preimage.extend_from_slice(&packet.payload);
    lora_stable_bytes_id(&preimage)
}

pub fn lora_stable_bytes_id(data: &[u8]) -> u32 {
    let digest = Sha256::digest(data);
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// Encodes a `BitchatPacket` into one or more LoRa-MTU `LoRaChunkFrame`s using a TTL/route-invariant ID.
pub fn lora_encode_packet(
    packet: &BitchatPacket,
    preset: LoRaRegionPreset,
) -> Option<Vec<LoRaChunkFrame>> {
    let raw = encode_packet(packet, false).ok()?;
    if raw.is_empty() || raw.len() > LORA_CHUNK_MAX_ENCODED_PACKET_BYTES {
        return None;
    }
    let packet_id = lora_stable_packet_id(packet);
    lora_encode_raw_payload(&raw, preset.max_air_frame_bytes(), Some(packet_id))
}

/// Encodes raw bytes (`1..=2048 B`) into `1..=12` LoRa chunk frames, applying raw DEFLATE
/// (`COMPRESSION_ZLIB` compatible) whenever `raw.len() >= 64` and compression strictly shrinks it.
pub fn lora_encode_raw_payload(
    raw: &[u8],
    max_air_frame_bytes: usize,
    packet_id_override: Option<u32>,
) -> Option<Vec<LoRaChunkFrame>> {
    if raw.is_empty() || raw.len() > LORA_CHUNK_MAX_ENCODED_PACKET_BYTES {
        return None;
    }
    let max_chunk_payload = max_air_frame_bytes.checked_sub(LORA_CHUNK_HEADER_BYTES)?;
    if max_chunk_payload < 32 {
        return None;
    }

    let (body, is_compressed) = if raw.len() >= 64 {
        if let Some(deflated) = raw_deflate_compress(raw) {
            if deflated.len() + 2 < raw.len() {
                let mut framed = Vec::with_capacity(2 + deflated.len());
                framed.extend_from_slice(&(raw.len() as u16).to_be_bytes());
                framed.extend_from_slice(&deflated);
                (framed, true)
            } else {
                (raw.to_vec(), false)
            }
        } else {
            (raw.to_vec(), false)
        }
    } else {
        (raw.to_vec(), false)
    };

    let chunk_count = body.len().div_ceil(max_chunk_payload);
    if chunk_count == 0 || chunk_count > LORA_CHUNK_MAX_CHUNKS {
        return None;
    }
    let packet_id = packet_id_override.unwrap_or_else(|| lora_stable_bytes_id(raw));
    let mut frames = Vec::with_capacity(chunk_count);
    for (idx, slice) in body.chunks(max_chunk_payload).enumerate() {
        frames.push(LoRaChunkFrame {
            is_compressed,
            packet_id,
            chunk_index: idx as u8,
            chunk_total: chunk_count as u8,
            payload: slice.to_vec(),
        });
    }
    Some(frames)
}

pub fn lora_decode_reassembled_body(body: &[u8], is_compressed: bool) -> Option<Vec<u8>> {
    if body.is_empty() {
        return None;
    }
    if !is_compressed {
        return (body.len() <= LORA_CHUNK_MAX_ENCODED_PACKET_BYTES).then(|| body.to_vec());
    }
    if body.len() <= 2 {
        return None;
    }
    let original_size = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if original_size == 0 || original_size > LORA_CHUNK_MAX_ENCODED_PACKET_BYTES {
        return None;
    }
    decompress_exact(&body[2..], original_size).ok()
}

fn raw_deflate_compress(data: &[u8]) -> Option<Vec<u8>> {
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::with_capacity(data.len()), Compression::default());
    encoder.write_all(data).ok()?;
    let out = encoder.finish().ok()?;
    (!out.is_empty()).then_some(out)
}

#[derive(Debug, Clone)]
struct LoRaAssembly {
    is_compressed: bool,
    total: usize,
    created_at_ms: u64,
    chunks: HashMap<usize, Vec<u8>>,
    total_bytes: usize,
}

/// Bounded in-memory micro-fragment reassembler for LoRa chunks (24 assemblies, 240s timeout).
#[derive(Debug, Default, Clone)]
pub struct LoRaReassemblyBuffer {
    assemblies: HashMap<u32, LoRaAssembly>,
}

impl LoRaReassemblyBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_count(&self) -> usize {
        self.assemblies.len()
    }

    pub fn reset(&mut self) {
        self.assemblies.clear();
    }

    pub fn prune_expired(&mut self, now_ms: u64) {
        self.assemblies
            .retain(|_, a| now_ms.saturating_sub(a.created_at_ms) <= LORA_REASSEMBLY_TIMEOUT_MS);
    }

    /// Inserts a validated chunk and returns the reassembled raw `BitchatPacket` bytes when complete.
    pub fn insert(&mut self, frame: LoRaChunkFrame, now_ms: u64) -> Option<Vec<u8>> {
        self.prune_expired(now_ms);
        let total = usize::from(frame.chunk_total);
        let idx = usize::from(frame.chunk_index);
        if total == 0 || total > LORA_CHUNK_MAX_CHUNKS || idx >= total {
            return None;
        }
        let max_assembly_bytes = LORA_CHUNK_MAX_ENCODED_PACKET_BYTES + 16;
        if frame.payload.len() > max_assembly_bytes {
            return None;
        }
        if frame.chunk_total == 1 {
            return lora_decode_reassembled_body(&frame.payload, frame.is_compressed);
        }

        if let Some(existing) = self.assemblies.get(&frame.packet_id) {
            if existing.total != total || existing.is_compressed != frame.is_compressed {
                return None;
            }
            if !existing.chunks.contains_key(&idx)
                && existing.total_bytes.saturating_add(frame.payload.len()) > max_assembly_bytes
            {
                // Reject oversized chunk without destroying an active legitimate assembly.
                return None;
            }
        } else {
            if self.assemblies.len() >= LORA_REASSEMBLY_MAX_ASSEMBLIES {
                if let Some((&oldest_key, _)) =
                    self.assemblies.iter().min_by_key(|(_, a)| a.created_at_ms)
                {
                    self.assemblies.remove(&oldest_key);
                }
            }
            self.assemblies.insert(
                frame.packet_id,
                LoRaAssembly {
                    is_compressed: frame.is_compressed,
                    total,
                    created_at_ms: now_ms,
                    chunks: HashMap::new(),
                    total_bytes: 0,
                },
            );
        }

        let assembly = self.assemblies.get_mut(&frame.packet_id)?;
        if let std::collections::hash_map::Entry::Vacant(e) = assembly.chunks.entry(idx) {
            if assembly.total_bytes.saturating_add(frame.payload.len()) > max_assembly_bytes {
                return None;
            }
            assembly.total_bytes += frame.payload.len();
            e.insert(frame.payload);
        }

        if assembly.chunks.len() < assembly.total {
            return None;
        }

        let completed = self.assemblies.remove(&frame.packet_id)?;
        let mut joined = Vec::with_capacity(completed.total_bytes);
        for i in 0..completed.total {
            joined.extend_from_slice(completed.chunks.get(&i)?);
        }
        lora_decode_reassembled_body(&joined, completed.is_compressed)
    }
}

// ---------------------------------------------------------------------------
// KISS TNC Framing (RNode / Reticulum BLE)
// ---------------------------------------------------------------------------

pub fn kiss_encode(payload: &[u8], command: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.push(KISS_FEND);
    for &b in std::iter::once(&command).chain(payload.iter()) {
        if b == KISS_FEND {
            out.push(KISS_FESC);
            out.push(KISS_TFEND);
        } else if b == KISS_FESC {
            out.push(KISS_FESC);
            out.push(KISS_TFESC);
        } else {
            out.push(b);
        }
    }
    out.push(KISS_FEND);
    out
}

/// Stateful stream decoder extracting complete KISS data frames (512 B cap).
#[derive(Debug, Default, Clone)]
pub struct KissStreamDecoder {
    in_frame: bool,
    escaping: bool,
    buffer: Vec<u8>,
}

impl KissStreamDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.in_frame = false;
        self.escaping = false;
        self.buffer.clear();
    }

    pub fn append(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut completed = Vec::new();
        for &byte in bytes {
            if byte == KISS_FEND {
                if self.in_frame && !self.escaping && self.buffer.len() > 1 {
                    let cmd = self.buffer[0];
                    if (cmd & 0x0F) == KISS_CMD_DATA_FRAME {
                        completed.push(self.buffer[1..].to_vec());
                    }
                }
                self.in_frame = true;
                self.escaping = false;
                self.buffer.clear();
                continue;
            }
            if !self.in_frame {
                continue;
            }
            if self.escaping {
                self.escaping = false;
                if byte == KISS_TFEND {
                    self.push_byte(KISS_FEND);
                } else if byte == KISS_TFESC {
                    self.push_byte(KISS_FESC);
                } else {
                    self.in_frame = false;
                    self.buffer.clear();
                }
                continue;
            }
            if byte == KISS_FESC {
                self.escaping = true;
                continue;
            }
            self.push_byte(byte);
        }
        completed
    }

    fn push_byte(&mut self, byte: u8) {
        if self.buffer.len() >= KISS_MAX_FRAME_BYTES {
            self.in_frame = false;
            self.escaping = false;
            self.buffer.clear();
            return;
        }
        self.buffer.push(byte);
    }
}

// ---------------------------------------------------------------------------
// Minimal Zero-Dependency Meshtastic BLE Protobuf Codec (PRIVATE_APP = 256)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshtasticFromRadioMessage {
    PrivateAppPayload(Vec<u8>),
    ConfigComplete(u32),
    Other,
}

/// Encodes `ToRadio.want_config_id` (field 3, varint) with non-zero nonce.
pub fn meshtastic_encode_want_config(nonce: u32) -> Vec<u8> {
    let nz = if nonce == 0 { 1 } else { nonce };
    let mut out = Vec::with_capacity(8);
    append_varint_field(3, u64::from(nz), &mut out);
    out
}

/// Encodes a `PRIVATE_APP` (portnum 256) broadcast `ToRadio` protobuf packet.
pub fn meshtastic_encode_to_radio(
    payload: &[u8],
    packet_id: u32,
    channel: u32,
    hop_limit: u32,
) -> Option<Vec<u8>> {
    if payload.is_empty() || payload.len() > MESHTASTIC_MAX_PAYLOAD_BYTES {
        return None;
    }
    let nz_id = if packet_id == 0 { 1 } else { packet_id };
    let mut data_msg = Vec::with_capacity(payload.len() + 16);
    append_varint_field(1, MESHTASTIC_PRIVATE_APP_PORTNUM, &mut data_msg);
    append_bytes_field(2, payload, &mut data_msg);

    let mut mesh_packet = Vec::with_capacity(data_msg.len() + 32);
    append_fixed32_field(2, MESHTASTIC_BROADCAST_NODE_ADDRESS, &mut mesh_packet);
    if channel > 0 {
        append_varint_field(3, u64::from(channel), &mut mesh_packet);
    }
    append_bytes_field(4, &data_msg, &mut mesh_packet);
    append_fixed32_field(6, nz_id, &mut mesh_packet);
    append_varint_field(9, u64::from(hop_limit.min(7)), &mut mesh_packet);

    let mut to_radio = Vec::with_capacity(mesh_packet.len() + 8);
    append_bytes_field(1, &mesh_packet, &mut to_radio);
    Some(to_radio)
}

/// Classifies an inbound Meshtastic `FromRadio` frame (`None` only if empty/oversized/malformed).
pub fn meshtastic_decode_from_radio_message(bytes: &[u8]) -> Option<MeshtasticFromRadioMessage> {
    if bytes.is_empty() || bytes.len() > 1024 {
        return None;
    }
    let mut mesh_packet: Option<&[u8]> = None;
    let mut config_complete_id: Option<u32> = None;
    let mut cursor = 0usize;

    while cursor < bytes.len() {
        let tag = read_varint(bytes, &mut cursor)?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        if field_number == 0 {
            return None;
        }
        match (field_number, wire_type) {
            (2, 2) => {
                mesh_packet = Some(read_length_delimited(bytes, &mut cursor)?);
            }
            (7, 0) => {
                let v = read_varint(bytes, &mut cursor)?;
                config_complete_id = Some(v as u32);
            }
            _ => {
                if !skip_field(wire_type, bytes, &mut cursor) {
                    return None;
                }
            }
        }
    }

    if let Some(id) = config_complete_id {
        return Some(MeshtasticFromRadioMessage::ConfigComplete(id));
    }
    if let Some(mp) = mesh_packet {
        if let Some(payload) = decode_private_app_payload(mp) {
            return Some(MeshtasticFromRadioMessage::PrivateAppPayload(payload));
        }
    }
    Some(MeshtasticFromRadioMessage::Other)
}

/// Extracts a `PRIVATE_APP` (256) payload from an inbound Meshtastic `FromRadio` message.
pub fn meshtastic_decode_from_radio(bytes: &[u8]) -> Option<Vec<u8>> {
    match meshtastic_decode_from_radio_message(bytes) {
        Some(MeshtasticFromRadioMessage::PrivateAppPayload(p)) => Some(p),
        _ => None,
    }
}

fn decode_private_app_payload(mesh_packet: &[u8]) -> Option<Vec<u8>> {
    let data_msg = find_length_delimited_field(4, mesh_packet)?;
    let mut portnum: Option<u64> = None;
    let mut payload: Option<&[u8]> = None;
    let mut cursor = 0usize;

    while cursor < data_msg.len() {
        let tag = read_varint(data_msg, &mut cursor)?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        if field_number == 0 {
            return None;
        }
        match (field_number, wire_type) {
            (1, 0) => portnum = Some(read_varint(data_msg, &mut cursor)?),
            (2, 2) => payload = Some(read_length_delimited(data_msg, &mut cursor)?),
            _ => {
                if !skip_field(wire_type, data_msg, &mut cursor) {
                    return None;
                }
            }
        }
    }

    let p = payload?;
    if portnum == Some(MESHTASTIC_PRIVATE_APP_PORTNUM)
        && !p.is_empty()
        && p.len() <= MESHTASTIC_MAX_PAYLOAD_BYTES
    {
        Some(p.to_vec())
    } else {
        None
    }
}

fn append_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v & 0x7F) as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn append_varint_field(field_number: u64, value: u64, out: &mut Vec<u8>) {
    append_varint(field_number << 3, out);
    append_varint(value, out);
}

fn append_fixed32_field(field_number: u64, value: u32, out: &mut Vec<u8>) {
    append_varint((field_number << 3) | 5, out);
    out.extend_from_slice(&value.to_le_bytes());
}

fn append_bytes_field(field_number: u64, value: &[u8], out: &mut Vec<u8>) {
    append_varint((field_number << 3) | 2, out);
    append_varint(value.len() as u64, out);
    out.extend_from_slice(value);
}

fn read_varint(data: &[u8], cursor: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    while *cursor < data.len() {
        let byte = data[*cursor];
        *cursor += 1;
        if shift == 63 && byte > 1 {
            return None;
        }
        result |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn read_length_delimited<'a>(data: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    let len_u64 = read_varint(data, cursor)?;
    if len_u64 > 4096 {
        return None;
    }
    let len = len_u64 as usize;
    let end = cursor.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let slice = &data[*cursor..end];
    *cursor = end;
    Some(slice)
}

fn skip_field(wire_type: u64, data: &[u8], cursor: &mut usize) -> bool {
    match wire_type {
        0 => read_varint(data, cursor).is_some(),
        1 => {
            if let Some(end) = cursor.checked_add(8) {
                if end <= data.len() {
                    *cursor = end;
                    return true;
                }
            }
            false
        }
        2 => read_length_delimited(data, cursor).is_some(),
        5 => {
            if let Some(end) = cursor.checked_add(4) {
                if end <= data.len() {
                    *cursor = end;
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn find_length_delimited_field(target: u64, data: &[u8]) -> Option<&[u8]> {
    let mut cursor = 0usize;
    while cursor < data.len() {
        let tag = read_varint(data, &mut cursor)?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;
        if field_number == 0 {
            return None;
        }
        if field_number == target && wire_type == 2 {
            return read_length_delimited(data, &mut cursor);
        }
        if !skip_field(wire_type, data, &mut cursor) {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc16_chunk_roundtrip_reassembly_kiss_and_meshtastic_protobuf() {
        // Standard CRC-16/CCITT-FALSE check vector ("123456789" == 0x29B1)
        assert_eq!(lora_crc16_ccitt(b"123456789"), 0x29B1);

        // Multi-chunk encode + out-of-order reassembly (compressed & uncompressed)
        let payload = vec![0x41u8; 600]; // compresses well
        let frames = lora_encode_raw_payload(&payload, 200, Some(0x1122_3344)).unwrap();
        assert!(frames[0].is_compressed);
        let mut buf = LoRaReassemblyBuffer::new();
        let mut reassembled = None;
        for f in frames.into_iter().rev() {
            let wire = f.encode().unwrap();
            let decoded = LoRaChunkFrame::decode(&wire).unwrap();
            if let Some(done) = buf.insert(decoded, 1_000) {
                reassembled = Some(done);
            }
        }
        assert_eq!(reassembled.as_deref(), Some(payload.as_slice()));

        // KISS escape roundtrip with FEND & FESC inside payload
        let kiss_payload = vec![0x01, KISS_FEND, 0x02, KISS_FESC, 0x03];
        let encoded = kiss_encode(&kiss_payload, KISS_CMD_DATA_FRAME);
        let mut dec = KissStreamDecoder::new();
        let mut out = Vec::new();
        for chunk in encoded.chunks(2) {
            out.extend(dec.append(chunk));
        }
        assert_eq!(out, vec![kiss_payload]);

        // Meshtastic ToRadio -> wrap as FromRadio (field 2) -> decode roundtrip
        let chunk = b"hello lora private app";
        let to_radio = meshtastic_encode_to_radio(chunk, 42, 0, 3).unwrap();
        // Extract field 1 (MeshPacket) from ToRadio and re-tag as field 2 (FromRadio.packet)
        let mesh_packet = find_length_delimited_field(1, &to_radio).unwrap();
        let mut from_radio = Vec::new();
        append_bytes_field(2, mesh_packet, &mut from_radio);
        assert_eq!(
            meshtastic_decode_from_radio(&from_radio).as_deref(),
            Some(chunk.as_slice())
        );

        let mut cfg_done = Vec::new();
        append_varint_field(7, 999, &mut cfg_done);
        assert_eq!(
            meshtastic_decode_from_radio_message(&cfg_done),
            Some(MeshtasticFromRadioMessage::ConfigComplete(999))
        );
    }
}
