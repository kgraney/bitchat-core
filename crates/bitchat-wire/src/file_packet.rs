use crate::error::WireError;
use crate::limits::file_transfer_limits;
use crate::tlv::{TlvLengthWidth, TlvWriter};

mod file_tags {
    pub const FILE_NAME: u8 = 0x01;
    pub const FILE_SIZE: u8 = 0x02;
    pub const MIME_TYPE: u8 = 0x03;
    pub const CONTENT: u8 = 0x04;
}

/// Canonical TLV payload for Bluetooth/Noise file transfers (voice notes, images, generic files).
///
/// Mixed-width v2 TLV wire format:
/// - `0x01` `fileName`: 2-byte BE length + UTF-8 bytes
/// - `0x02` `fileSize`: 2-byte BE length (4) + 4-byte BE uint32 (decode also accepts legacy 8-byte uint64)
/// - `0x03` `mimeType`: 2-byte BE length + UTF-8 bytes
/// - `0x04` `content`:  4-byte BE length + raw bytes (decode also falls back to legacy 2-byte BE length)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePacket {
    pub file_name: Option<String>,
    pub file_size: Option<u64>,
    pub mime_type: Option<String>,
    pub content: Vec<u8>,
}

impl FilePacket {
    pub fn can_encode(&self) -> bool {
        let resolved_size = self.file_size.unwrap_or(self.content.len() as u64);
        if resolved_size > u32::MAX as u64 {
            return false;
        }
        if resolved_size > file_transfer_limits::MAX_PAYLOAD_BYTES as u64 {
            return false;
        }
        if self.content.len() > u32::MAX as usize {
            return false;
        }
        file_transfer_limits::is_valid_payload(self.content.len())
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if !self.can_encode() {
            return Err(WireError::PayloadTooLarge {
                actual: self.content.len(),
                limit: file_transfer_limits::MAX_PAYLOAD_BYTES,
            });
        }
        let resolved_size = self.file_size.unwrap_or(self.content.len() as u64) as u32;
        let name_bytes = self
            .file_name
            .as_deref()
            .map(str::as_bytes)
            .filter(|b| b.len() <= u16::MAX as usize);
        let mime_bytes = self
            .mime_type
            .as_deref()
            .map(str::as_bytes)
            .filter(|b| b.len() <= u16::MAX as usize);

        let capacity = name_bytes.map_or(0, |b| 3 + b.len())
            + 7
            + mime_bytes.map_or(0, |b| 3 + b.len())
            + 5
            + self.content.len();

        let mut writer = TlvWriter::with_capacity(TlvLengthWidth::TwoBytes, capacity);
        if let Some(name) = name_bytes {
            writer.append(file_tags::FILE_NAME, name);
        }
        writer.append(file_tags::FILE_SIZE, &resolved_size.to_be_bytes());
        if let Some(mime) = mime_bytes {
            writer.append(file_tags::MIME_TYPE, mime);
        }
        writer.append_four_byte_length(file_tags::CONTENT, &self.content);
        Ok(writer.into_bytes())
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        let mut cursor = 0usize;
        let mut file_name: Option<String> = None;
        let mut file_size: Option<u64> = None;
        let mut mime_type: Option<String> = None;
        let mut content: Vec<u8> = Vec::new();

        while cursor < data.len() {
            let tag = data[cursor];
            cursor += 1;

            let length: usize = if tag == file_tags::CONTENT {
                let snapshot = cursor;
                if let Some(canonical) = read_be_len(data, &mut cursor, 4) {
                    if canonical <= data.len() - cursor {
                        canonical
                    } else {
                        cursor = snapshot;
                        read_be_len(data, &mut cursor, 2).ok_or(WireError::MalformedTlv)?
                    }
                } else {
                    cursor = snapshot;
                    read_be_len(data, &mut cursor, 2).ok_or(WireError::MalformedTlv)?
                }
            } else {
                read_be_len(data, &mut cursor, 2).ok_or(WireError::MalformedTlv)?
            };

            if data.len() - cursor < length {
                return Err(WireError::MalformedTlv);
            }
            let value = &data[cursor..cursor + length];
            cursor += length;

            match tag {
                file_tags::FILE_NAME => {
                    file_name = std::str::from_utf8(value).ok().map(str::to_string);
                }
                file_tags::FILE_SIZE => {
                    if length == 4 || length == 8 {
                        let mut sz: u64 = 0;
                        for &b in value {
                            sz = (sz << 8) | (b as u64);
                        }
                        if sz > file_transfer_limits::MAX_PAYLOAD_BYTES as u64 {
                            return Err(WireError::PayloadTooLarge {
                                actual: sz as usize,
                                limit: file_transfer_limits::MAX_PAYLOAD_BYTES,
                            });
                        }
                        file_size = Some(sz);
                    }
                }
                file_tags::MIME_TYPE => {
                    mime_type = std::str::from_utf8(value).ok().map(str::to_string);
                }
                file_tags::CONTENT => {
                    let proposed = content.len().saturating_add(value.len());
                    if proposed > file_transfer_limits::MAX_PAYLOAD_BYTES {
                        return Err(WireError::PayloadTooLarge {
                            actual: proposed,
                            limit: file_transfer_limits::MAX_PAYLOAD_BYTES,
                        });
                    }
                    content.extend_from_slice(value);
                }
                _ => {
                    // Forward-compatible skip of unknown tags.
                }
            }
        }

        if content.is_empty() {
            return Err(WireError::MissingRequiredField("content"));
        }
        if !file_transfer_limits::is_valid_payload(content.len()) {
            return Err(WireError::PayloadTooLarge {
                actual: content.len(),
                limit: file_transfer_limits::MAX_PAYLOAD_BYTES,
            });
        }

        let resolved_size = file_size.unwrap_or(content.len() as u64);
        Ok(Self {
            file_name,
            file_size: Some(resolved_size),
            mime_type,
            content,
        })
    }
}

fn read_be_len(data: &[u8], cursor: &mut usize, width: usize) -> Option<usize> {
    if data.len().saturating_sub(*cursor) < width {
        return None;
    }
    let mut val: u64 = 0;
    for _ in 0..width {
        val = (val << 8) | (data[*cursor] as u64);
        *cursor += 1;
    }
    usize::try_from(val).ok()
}
