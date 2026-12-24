use crate::error::WireError;
use crate::gcs::GCS_MAX_P;
use crate::message_type::MessageType;
use crate::peer::{bytes_to_lower_hex, parse_hex_bytes};
use crate::tlv::{TlvLengthWidth, TlvReader, TlvStep, TlvWriter};

/// Bitfield describing which message types are covered by a `REQUEST_SYNC` round.
///
/// Bit-to-MessageType mapping matches both iOS (`SyncTypeFlags.swift`) and Android:
/// 0: Announce, 1: Message, 2: Leave, 3: NoiseHandshake, 4: NoiseEncrypted,
/// 5: Fragment, 6: RequestSync, 7: FileTransfer, 8: BoardPost, 9: PrekeyBundle, 10: GroupMessage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SyncTypeFlags(u64);

impl SyncTypeFlags {
    pub const KNOWN_TYPE_MASK: u64 = (1 << 11) - 1;

    pub const ANNOUNCE: Self = Self(1 << 0);
    pub const MESSAGE: Self = Self(1 << 1);
    pub const LEAVE: Self = Self(1 << 2);
    pub const NOISE_HANDSHAKE: Self = Self(1 << 3);
    pub const NOISE_ENCRYPTED: Self = Self(1 << 4);
    pub const FRAGMENT: Self = Self(1 << 5);
    pub const REQUEST_SYNC: Self = Self(1 << 6);
    pub const FILE_TRANSFER: Self = Self(1 << 7);
    pub const BOARD_POST: Self = Self(1 << 8);
    pub const PREKEY_BUNDLE: Self = Self(1 << 9);
    pub const GROUP_MESSAGE: Self = Self(1 << 10);

    /// Default legacy type set (`ANNOUNCE | MESSAGE`) served when TLV `0x04` is omitted.
    pub const PUBLIC_MESSAGES: Self = Self((1 << 0) | (1 << 1));
    /// Fragment and file transfer sync pair (`FRAGMENT | FILE_TRANSFER`).
    pub const FRAGMENTS_AND_FILES: Self = Self((1 << 5) | (1 << 7));

    pub const fn from_raw(raw: u64) -> Self {
        Self(raw & Self::KNOWN_TYPE_MASK)
    }

    pub const fn raw_value(self) -> u64 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn union(self, other: Self) -> Self {
        Self((self.0 | other.0) & Self::KNOWN_TYPE_MASK)
    }

    pub const fn bit_index_for(msg_type: MessageType) -> Option<u8> {
        match msg_type {
            MessageType::Announce => Some(0),
            MessageType::Message => Some(1),
            MessageType::Leave => Some(2),
            MessageType::NoiseHandshake => Some(3),
            MessageType::NoiseEncrypted => Some(4),
            MessageType::Fragment => Some(5),
            MessageType::RequestSync => Some(6),
            MessageType::FileTransfer => Some(7),
            MessageType::BoardPost => Some(8),
            MessageType::PrekeyBundle => Some(9),
            MessageType::GroupMessage => Some(10),
            MessageType::CourierEnvelope
            | MessageType::Ping
            | MessageType::Pong
            | MessageType::NostrCarrier
            | MessageType::VoiceFrame
            | MessageType::AnnounceV2 => None,
        }
    }

    pub const fn contains_type(self, msg_type: MessageType) -> bool {
        match Self::bit_index_for(msg_type) {
            Some(bit) => (self.0 & (1u64 << bit)) != 0,
            None => false,
        }
    }

    /// Minimal little-endian encoding (1..=8 bytes, trailing zero bytes omitted).
    /// Returns `None` when empty (`raw == 0`), matching iOS `SyncTypeFlags.toData()`,
    /// so `RequestSyncPacket::encode` omits TLV `0x04` instead of encoding `[0x00]`.
    pub fn encode(self) -> Option<Vec<u8>> {
        if self.0 == 0 {
            return None;
        }
        let mut value = self.0;
        let mut out = Vec::with_capacity(8);
        while value != 0 {
            out.push((value & 0xFF) as u8);
            value >>= 8;
        }
        Some(out)
    }

    /// Decode 1..=8 little-endian bytes, masking out unknown high bits.
    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.is_empty() || data.len() > 8 {
            return None;
        }
        let mut raw = 0u64;
        for (idx, &b) in data.iter().enumerate() {
            raw |= (b as u64) << (8 * idx);
        }
        Some(Self::from_raw(raw))
    }
}

/// `REQUEST_SYNC` payload (2-byte BE length TLVs):
/// - `0x01`: P (1 byte)
/// - `0x02`: M (4 bytes BE)
/// - `0x03`: GCS filter bitstream bytes
/// - `0x04`: optional `SyncTypeFlags`
/// - `0x05`: optional `since_timestamp` (8 bytes BE)
/// - `0x06`: optional `fragment_id_filter` (UTF-8 comma-separated 16-hex-char 8-byte IDs)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestSyncPacket {
    pub p: u8,
    pub m: u32,
    pub data: Vec<u8>,
    pub types: Option<SyncTypeFlags>,
    pub since_timestamp: Option<u64>,
    pub fragment_id_filter: Option<String>,
}

impl RequestSyncPacket {
    pub const DEFAULT_MAX_ACCEPT_BYTES: usize = 1024;
    pub const MAX_FRAGMENT_ID_FILTER_COUNT: usize = 60;

    const TAG_P: u8 = 0x01;
    const TAG_M: u8 = 0x02;
    const TAG_DATA: u8 = 0x03;
    const TAG_TYPES: u8 = 0x04;
    const TAG_SINCE_TIMESTAMP: u8 = 0x05;
    const TAG_FRAGMENT_ID_FILTER: u8 = 0x06;

    pub fn encode_fragment_id_filter(fragment_ids: &[[u8; 8]]) -> Option<String> {
        if fragment_ids.is_empty() {
            return None;
        }
        let tokens: Vec<String> = fragment_ids
            .iter()
            .take(Self::MAX_FRAGMENT_ID_FILTER_COUNT)
            .map(|id| bytes_to_lower_hex(id))
            .collect();
        Some(tokens.join(","))
    }

    pub fn decode_fragment_id_filter(filter: &str) -> Vec<[u8; 8]> {
        let mut ids = Vec::new();
        for token in filter
            .split(',')
            .filter(|t| !t.is_empty())
            .take(Self::MAX_FRAGMENT_ID_FILTER_COUNT)
        {
            if token.len() == 16 {
                if let Some(bytes) = parse_hex_bytes(token) {
                    if let Ok(arr) = <[u8; 8]>::try_from(bytes.as_slice()) {
                        if !ids.contains(&arr) {
                            ids.push(arr);
                        }
                    }
                }
            }
        }
        ids
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut writer = TlvWriter::with_capacity(TlvLengthWidth::TwoBytes, 16 + self.data.len());
        writer.append(Self::TAG_P, &[self.p]);
        writer.append(Self::TAG_M, &self.m.to_be_bytes());
        if !writer.append(Self::TAG_DATA, &self.data) {
            return Err(WireError::PayloadTooLarge {
                actual: self.data.len(),
                limit: u16::MAX as usize,
            });
        }
        if let Some(types) = self.types {
            if let Some(bytes) = types.encode() {
                writer.append(Self::TAG_TYPES, &bytes);
            }
        }
        if let Some(ts) = self.since_timestamp {
            writer.append(Self::TAG_SINCE_TIMESTAMP, &ts.to_be_bytes());
        }
        if let Some(fid) = &self.fragment_id_filter {
            if !writer.append(Self::TAG_FRAGMENT_ID_FILTER, fid.as_bytes()) {
                return Err(WireError::PayloadTooLarge {
                    actual: fid.len(),
                    limit: u16::MAX as usize,
                });
            }
        }
        Ok(writer.into_bytes())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        Self::decode_with_cap(bytes, Self::DEFAULT_MAX_ACCEPT_BYTES)
    }

    pub fn decode_with_cap(bytes: &[u8], max_accept_bytes: usize) -> Result<Self, WireError> {
        let mut reader = TlvReader::new(bytes, TlvLengthWidth::TwoBytes);
        let mut p: Option<u8> = None;
        let mut m: Option<u32> = None;
        let mut data: Option<Vec<u8>> = None;
        let mut types: Option<SyncTypeFlags> = None;
        let mut since_timestamp: Option<u64> = None;
        let mut fragment_id_filter: Option<String> = None;

        loop {
            match reader.next(true) {
                TlvStep::End => break,
                TlvStep::Malformed => return Err(WireError::MalformedTlv),
                TlvStep::Entry { tag, value } => match tag {
                    Self::TAG_P => {
                        if value.len() == 1 {
                            p = Some(value[0]);
                        }
                    }
                    Self::TAG_M => {
                        if value.len() == 4 {
                            m = Some(u32::from_be_bytes(value.try_into().unwrap()));
                        }
                    }
                    Self::TAG_DATA => {
                        if value.len() > max_accept_bytes {
                            return Err(WireError::PayloadTooLarge {
                                actual: value.len(),
                                limit: max_accept_bytes,
                            });
                        }
                        data = Some(value.to_vec());
                    }
                    Self::TAG_TYPES => {
                        if let Some(decoded) = SyncTypeFlags::decode(value) {
                            types = Some(decoded);
                        }
                    }
                    Self::TAG_SINCE_TIMESTAMP => {
                        if value.len() == 8 {
                            since_timestamp = Some(u64::from_be_bytes(value.try_into().unwrap()));
                        }
                    }
                    Self::TAG_FRAGMENT_ID_FILTER if value.len() <= max_accept_bytes => {
                        if let Ok(s) = std::str::from_utf8(value) {
                            fragment_id_filter = Some(s.to_string());
                        }
                    }
                    _ => {
                        // Forward-compatible: ignore unknown TLVs.
                    }
                },
            }
        }

        let Some(p) = p else {
            return Err(WireError::MissingRequiredField("p"));
        };
        let Some(m) = m else {
            return Err(WireError::MissingRequiredField("m"));
        };
        let Some(data) = data else {
            return Err(WireError::MissingRequiredField("data"));
        };
        if p == 0 || p > GCS_MAX_P || m == 0 {
            return Err(WireError::InvalidPayload(
                "invalid RequestSyncPacket P or M",
            ));
        }

        Ok(Self {
            p,
            m,
            data,
            types,
            since_timestamp,
            fragment_id_filter,
        })
    }
}
