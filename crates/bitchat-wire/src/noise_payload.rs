use crate::error::WireError;

/// Types of payloads embedded inside Noise-encrypted transport frames (`MessageType::NoiseEncrypted`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoisePayloadType {
    PrivateMessage = 0x01,
    ReadReceipt = 0x02,
    Delivered = 0x03,
    GroupInvite = 0x06,
    GroupKeyUpdate = 0x07,
    VoiceFrame = 0x08,
    VerifyChallenge = 0x10,
    VerifyResponse = 0x11,
    Vouch = 0x12,
    /// Canonical deployed private-file type (`0x20`).
    /// Note: prerelease alias `0x09` decodes to `PrivateFile` and re-encodes as `0x20`.
    PrivateFile = 0x20,
    AuthenticatedPeerState = 0x21,
    NostrRouteExchange = 0x22,
    UwbHandshake = 0x23,
    WifiBulkOffer = 0x24,
    WifiBulkAccept = 0x25,
}

impl NoisePayloadType {
    /// Prerelease alias accepted on decode and canonicalized to `PrivateFile (0x20)`.
    pub const PRERELEASE_PRIVATE_FILE_RAW: u8 = 0x09;

    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::PrivateMessage),
            0x02 => Some(Self::ReadReceipt),
            0x03 => Some(Self::Delivered),
            0x06 => Some(Self::GroupInvite),
            0x07 => Some(Self::GroupKeyUpdate),
            0x08 => Some(Self::VoiceFrame),
            0x09 | 0x20 => Some(Self::PrivateFile),
            0x10 => Some(Self::VerifyChallenge),
            0x11 => Some(Self::VerifyResponse),
            0x12 => Some(Self::Vouch),
            0x21 => Some(Self::AuthenticatedPeerState),
            0x22 => Some(Self::NostrRouteExchange),
            0x23 => Some(Self::UwbHandshake),
            0x24 => Some(Self::WifiBulkOffer),
            0x25 => Some(Self::WifiBulkAccept),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::PrivateMessage => "privateMessage",
            Self::ReadReceipt => "readReceipt",
            Self::Delivered => "delivered",
            Self::GroupInvite => "groupInvite",
            Self::GroupKeyUpdate => "groupKeyUpdate",
            Self::VoiceFrame => "voiceFrame",
            Self::VerifyChallenge => "verifyChallenge",
            Self::VerifyResponse => "verifyResponse",
            Self::Vouch => "vouch",
            Self::PrivateFile => "privateFile",
            Self::AuthenticatedPeerState => "authenticatedPeerState",
            Self::NostrRouteExchange => "nostrRouteExchange",
            Self::UwbHandshake => "uwbHandshake",
            Self::WifiBulkOffer => "wifiBulkOffer",
            Self::WifiBulkAccept => "wifiBulkAccept",
        }
    }
}

/// Decrypted Noise transport envelope: `[type_byte][body...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoisePayload {
    pub payload_type: NoisePayloadType,
    pub data: Vec<u8>,
}

impl NoisePayload {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.data.len());
        out.push(self.payload_type.as_u8());
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let Some(&raw_type) = bytes.first() else {
            return Err(WireError::TruncatedFrame);
        };
        let Some(payload_type) = NoisePayloadType::from_u8(raw_type) else {
            return Err(WireError::UnknownType(raw_type));
        };
        Ok(Self {
            payload_type,
            data: bytes[1..].to_vec(),
        })
    }
}

/// Private direct-message TLV body carried inside `NoisePayloadType::PrivateMessage (0x01)`.
///
/// - Tag `0x00`: `message_id` (1-byte length, `<= 255` UTF-8 bytes)
/// - Tag `0x01`: `content` (1-byte length, `<= 255` UTF-8 bytes; legacy/BLE default)
/// - Tag `0x02`: `extended_content` (2-byte BE length, `<= 16_000` UTF-8 bytes; opt-in via `allow_extended_content`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateMessagePacket {
    pub message_id: String,
    pub content: String,
}

impl PrivateMessagePacket {
    pub const MAX_CONTENT_UTF8_BYTES: usize = 255;
    pub const MAX_EXTENDED_CONTENT_UTF8_BYTES: usize = 16_000;

    const TAG_MESSAGE_ID: u8 = 0x00;
    const TAG_CONTENT: u8 = 0x01;
    const TAG_EXTENDED_CONTENT: u8 = 0x02;

    pub fn encode(&self, allow_extended_content: bool) -> Result<Vec<u8>, WireError> {
        let id_bytes = self.message_id.as_bytes();
        let content_bytes = self.content.as_bytes();
        let content_limit = if allow_extended_content {
            Self::MAX_EXTENDED_CONTENT_UTF8_BYTES
        } else {
            Self::MAX_CONTENT_UTF8_BYTES
        };

        if id_bytes.is_empty() {
            return Err(WireError::MissingRequiredField("message_id"));
        }
        if id_bytes.len() > Self::MAX_CONTENT_UTF8_BYTES {
            return Err(WireError::PayloadTooLarge {
                actual: id_bytes.len(),
                limit: Self::MAX_CONTENT_UTF8_BYTES,
            });
        }
        if content_bytes.len() > content_limit {
            return Err(WireError::PayloadTooLarge {
                actual: content_bytes.len(),
                limit: content_limit,
            });
        }

        let uses_extended = content_bytes.len() > Self::MAX_CONTENT_UTF8_BYTES;
        let mut out = Vec::with_capacity(
            2 + id_bytes.len() + if uses_extended { 3 } else { 2 } + content_bytes.len(),
        );
        out.push(Self::TAG_MESSAGE_ID);
        out.push(id_bytes.len() as u8);
        out.extend_from_slice(id_bytes);

        if uses_extended {
            out.push(Self::TAG_EXTENDED_CONTENT);
            out.extend_from_slice(&(content_bytes.len() as u16).to_be_bytes());
        } else {
            out.push(Self::TAG_CONTENT);
            out.push(content_bytes.len() as u8);
        }
        out.extend_from_slice(content_bytes);
        Ok(out)
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        let mut cursor = 0usize;
        let mut message_id: Option<String> = None;
        let mut content: Option<String> = None;

        while cursor < data.len() {
            let remaining = data.len() - cursor;
            // Preserve legacy termination when a lone trailing byte remains after complete TLVs.
            if remaining < 2 {
                break;
            }
            let tag = data[cursor];
            cursor += 1;

            let length: usize = match tag {
                Self::TAG_MESSAGE_ID | Self::TAG_CONTENT => {
                    let l = data[cursor] as usize;
                    cursor += 1;
                    l
                }
                Self::TAG_EXTENDED_CONTENT => {
                    if data.len() - cursor < 2 {
                        return Err(WireError::MalformedTlv);
                    }
                    let l = u16::from_be_bytes([data[cursor], data[cursor + 1]]) as usize;
                    cursor += 2;
                    if l > Self::MAX_EXTENDED_CONTENT_UTF8_BYTES {
                        return Err(WireError::PayloadTooLarge {
                            actual: l,
                            limit: Self::MAX_EXTENDED_CONTENT_UTF8_BYTES,
                        });
                    }
                    l
                }
                _ => return Err(WireError::MalformedTlv),
            };

            if data.len() - cursor < length {
                return Err(WireError::MalformedTlv);
            }
            let value = &data[cursor..cursor + length];
            cursor += length;

            let text = std::str::from_utf8(value)
                .map_err(|_| WireError::InvalidPayload("invalid UTF-8 in PrivateMessagePacket"))?
                .to_string();

            match tag {
                Self::TAG_MESSAGE_ID => {
                    if message_id.is_some() {
                        return Err(WireError::DuplicateTlv(tag));
                    }
                    if text.is_empty() {
                        return Err(WireError::InvalidPayload(
                            "empty message_id in PrivateMessagePacket",
                        ));
                    }
                    message_id = Some(text);
                }
                Self::TAG_CONTENT | Self::TAG_EXTENDED_CONTENT => {
                    if content.is_some() {
                        return Err(WireError::DuplicateTlv(tag));
                    }
                    content = Some(text);
                }
                _ => unreachable!(),
            }
        }

        let Some(message_id) = message_id else {
            return Err(WireError::MissingRequiredField("message_id"));
        };
        let Some(content) = content else {
            return Err(WireError::MissingRequiredField("content"));
        };
        Ok(Self {
            message_id,
            content,
        })
    }
}
