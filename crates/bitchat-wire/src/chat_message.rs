use crate::error::WireError;

mod chat_flags {
    pub const IS_RELAY: u8 = 0x01;
    pub const IS_PRIVATE: u8 = 0x02;
    pub const HAS_ORIGINAL_SENDER: u8 = 0x04;
    pub const HAS_RECIPIENT_NICKNAME: u8 = 0x08;
    pub const HAS_SENDER_PEER_ID: u8 = 0x10;
    pub const HAS_MENTIONS: u8 = 0x20;
    pub const HAS_CHANNEL: u8 = 0x40;
    pub const IS_ENCRYPTED: u8 = 0x80;
}

/// Wire payload for `BitchatMessage` (chat message binary payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessagePayload {
    pub id: String,
    pub sender: String,
    pub content: String,
    pub timestamp_millis: u64,
    pub is_relay: bool,
    pub is_private: bool,
    pub original_sender: Option<String>,
    pub recipient_nickname: Option<String>,
    pub sender_peer_id: Option<String>,
    pub mentions: Option<Vec<String>>,
    pub channel: Option<String>,
    pub is_encrypted: bool,
    pub encrypted_content: Option<Vec<u8>>,
}

impl ChatMessagePayload {
    pub fn encode(&self) -> Vec<u8> {
        let mut flag_bits: u8 = 0;
        if self.is_relay {
            flag_bits |= chat_flags::IS_RELAY;
        }
        if self.is_private {
            flag_bits |= chat_flags::IS_PRIVATE;
        }
        if self.original_sender.is_some() {
            flag_bits |= chat_flags::HAS_ORIGINAL_SENDER;
        }
        if self.recipient_nickname.is_some() {
            flag_bits |= chat_flags::HAS_RECIPIENT_NICKNAME;
        }
        if self.sender_peer_id.is_some() {
            flag_bits |= chat_flags::HAS_SENDER_PEER_ID;
        }
        if self.mentions.as_ref().is_some_and(|m| !m.is_empty()) {
            flag_bits |= chat_flags::HAS_MENTIONS;
        }
        if self.channel.is_some() {
            flag_bits |= chat_flags::HAS_CHANNEL;
        }
        if self.is_encrypted {
            flag_bits |= chat_flags::IS_ENCRYPTED;
        }

        let mut out = Vec::with_capacity(64 + self.content.len());
        out.push(flag_bits);
        out.extend_from_slice(&self.timestamp_millis.to_be_bytes());

        write_len1_str(&mut out, &self.id);
        write_len1_str(&mut out, &self.sender);

        if self.is_encrypted {
            if let Some(enc) = &self.encrypted_content {
                let len = enc.len().min(u16::MAX as usize);
                out.extend_from_slice(&(len as u16).to_be_bytes());
                out.extend_from_slice(&enc[..len]);
            } else {
                write_len2_str(&mut out, &self.content);
            }
        } else {
            write_len2_str(&mut out, &self.content);
        }

        if let Some(orig) = &self.original_sender {
            write_len1_str(&mut out, orig);
        }
        if let Some(recip) = &self.recipient_nickname {
            write_len1_str(&mut out, recip);
        }
        if let Some(peer_id) = &self.sender_peer_id {
            write_len1_str(&mut out, peer_id);
        }
        if let Some(mentions) = &self.mentions {
            if !mentions.is_empty() {
                let count = mentions.len().min(255);
                out.push(count as u8);
                for m in mentions.iter().take(count) {
                    write_len1_str(&mut out, m);
                }
            }
        }
        if let Some(ch) = &self.channel {
            write_len1_str(&mut out, ch);
        }

        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        // Minimum: flags(1) + timestamp(8) + id_len(1) + sender_len(1) + content_len(2) = 13
        if data.len() < 13 {
            return Err(WireError::TruncatedFrame);
        }

        let flag_bits = data[0];
        let is_relay = (flag_bits & chat_flags::IS_RELAY) != 0;
        let is_private = (flag_bits & chat_flags::IS_PRIVATE) != 0;
        let has_original_sender = (flag_bits & chat_flags::HAS_ORIGINAL_SENDER) != 0;
        let has_recipient_nickname = (flag_bits & chat_flags::HAS_RECIPIENT_NICKNAME) != 0;
        let has_sender_peer_id = (flag_bits & chat_flags::HAS_SENDER_PEER_ID) != 0;
        let has_mentions = (flag_bits & chat_flags::HAS_MENTIONS) != 0;
        let has_channel = (flag_bits & chat_flags::HAS_CHANNEL) != 0;
        let is_encrypted = (flag_bits & chat_flags::IS_ENCRYPTED) != 0;

        let timestamp_millis = u64::from_be_bytes(data[1..9].try_into().unwrap());
        let mut cursor = 9usize;

        let id = read_len1_str_required(data, &mut cursor)?;
        let sender = read_len1_str_required(data, &mut cursor)?;

        if data.len() - cursor < 2 {
            return Err(WireError::TruncatedFrame);
        }
        let content_len = u16::from_be_bytes([data[cursor], data[cursor + 1]]) as usize;
        cursor += 2;
        if data.len() - cursor < content_len {
            return Err(WireError::TruncatedFrame);
        }
        let body = &data[cursor..cursor + content_len];
        cursor += content_len;

        let (content, encrypted_content) = if is_encrypted {
            (String::new(), Some(body.to_vec()))
        } else {
            let text = std::str::from_utf8(body)
                .map_err(|_| WireError::InvalidPayload("invalid UTF-8 in chat message content"))?
                .to_string();
            (text, None)
        };

        let original_sender = if has_original_sender {
            read_len1_str_optional(data, &mut cursor)?
        } else {
            None
        };
        let recipient_nickname = if has_recipient_nickname {
            read_len1_str_optional(data, &mut cursor)?
        } else {
            None
        };
        let sender_peer_id = if has_sender_peer_id {
            read_len1_str_optional(data, &mut cursor)?
        } else {
            None
        };

        let mentions = if has_mentions && cursor < data.len() {
            let count = data[cursor] as usize;
            cursor += 1;
            let mut list = Vec::with_capacity(count);
            for _ in 0..count {
                if let Some(m) = read_len1_str_optional(data, &mut cursor)? {
                    list.push(m);
                }
            }
            if list.is_empty() {
                None
            } else {
                Some(list)
            }
        } else {
            None
        };

        let channel = if has_channel {
            read_len1_str_optional(data, &mut cursor)?
        } else {
            None
        };

        Ok(Self {
            id,
            sender,
            content,
            timestamp_millis,
            is_relay,
            is_private,
            original_sender,
            recipient_nickname,
            sender_peer_id,
            mentions,
            channel,
            is_encrypted,
            encrypted_content,
        })
    }
}

fn write_len1_str(out: &mut Vec<u8>, s: &str) {
    let bytes = truncate_utf8_bytes(s.as_bytes(), 255);
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
}

fn write_len2_str(out: &mut Vec<u8>, s: &str) {
    let bytes = truncate_utf8_bytes(s.as_bytes(), u16::MAX as usize);
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn truncate_utf8_bytes(bytes: &[u8], max_len: usize) -> &[u8] {
    if bytes.len() <= max_len {
        return bytes;
    }
    let mut end = max_len;
    while end > 0 && (bytes[end] & 0xC0) == 0x80 {
        end -= 1;
    }
    &bytes[..end]
}

fn read_len1_str_required(data: &[u8], cursor: &mut usize) -> Result<String, WireError> {
    if *cursor >= data.len() {
        return Err(WireError::TruncatedFrame);
    }
    let len = data[*cursor] as usize;
    *cursor += 1;
    if data.len() - *cursor < len {
        return Err(WireError::TruncatedFrame);
    }
    let slice = &data[*cursor..*cursor + len];
    *cursor += len;
    std::str::from_utf8(slice)
        .map(str::to_string)
        .map_err(|_| WireError::InvalidPayload("invalid UTF-8 in ChatMessagePayload"))
}

fn read_len1_str_optional(data: &[u8], cursor: &mut usize) -> Result<Option<String>, WireError> {
    if *cursor >= data.len() {
        return Ok(None);
    }
    let len = data[*cursor] as usize;
    *cursor += 1;
    if data.len() - *cursor < len {
        *cursor = data.len();
        return Ok(None);
    }
    let slice = &data[*cursor..*cursor + len];
    *cursor += len;
    let s = std::str::from_utf8(slice)
        .map(str::to_string)
        .map_err(|_| {
            WireError::InvalidPayload("invalid UTF-8 in optional ChatMessagePayload field")
        })?;
    Ok(Some(s))
}
