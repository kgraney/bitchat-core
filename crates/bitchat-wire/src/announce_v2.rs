use crate::error::WireError;
use crate::peer::PeerCapabilities;
use crate::tlv::{TlvLengthWidth, TlvReader, TlvStep, TlvWriter};

pub const PEER_ROTATION_ID_SIZE: usize = 8;
pub const PEER_ROTATION_TAG_SLOTS: usize = 8;
pub const ANNOUNCE_V2_TAG_BLOCK_SIZE: usize = PEER_ROTATION_TAG_SLOTS * PEER_ROTATION_ID_SIZE;
pub const ANNOUNCE_V2_MAX_BRIDGE_GEOHASH_LEN: usize = 12;

const TLV_EPOCH: u8 = 0x01;
const TLV_TAG_BLOCK: u8 = 0x02;
const TLV_CAPABILITIES: u8 = 0x03;
const TLV_BRIDGE_GEOHASH: u8 = 0x04;

/// Unsigned rotating-identity announce payload (`MessageType::AnnounceV2 = 0x05`).
///
/// Uses 1-byte length TLVs matching iOS `AnnounceV2Packet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnounceV2Packet {
    pub epoch: u32,
    pub tag_block: [u8; ANNOUNCE_V2_TAG_BLOCK_SIZE],
    pub capabilities: Option<PeerCapabilities>,
    pub bridge_geohash: Option<String>,
}

impl AnnounceV2Packet {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut writer = TlvWriter::with_capacity(
            TlvLengthWidth::OneByte,
            2 + 4 + 2 + ANNOUNCE_V2_TAG_BLOCK_SIZE + 24,
        );
        if !writer.append(TLV_EPOCH, &self.epoch.to_be_bytes())
            || !writer.append(TLV_TAG_BLOCK, &self.tag_block)
        {
            return Err(WireError::MalformedTlv);
        }
        if let Some(caps) = self.capabilities {
            if !writer.append(TLV_CAPABILITIES, &caps.encode()) {
                return Err(WireError::MalformedTlv);
            }
        }
        if let Some(ref gh) = self.bridge_geohash {
            if !gh.is_empty() {
                if gh.len() > ANNOUNCE_V2_MAX_BRIDGE_GEOHASH_LEN {
                    return Err(WireError::InvalidPayload("bridge geohash exceeds 12 bytes"));
                }
                if !writer.append(TLV_BRIDGE_GEOHASH, gh.as_bytes()) {
                    return Err(WireError::MalformedTlv);
                }
            }
        }
        Ok(writer.into_bytes())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut reader = TlvReader::new(bytes, TlvLengthWidth::OneByte);
        let mut epoch: Option<u32> = None;
        let mut tag_block: Option<[u8; ANNOUNCE_V2_TAG_BLOCK_SIZE]> = None;
        let mut capabilities: Option<PeerCapabilities> = None;
        let mut bridge_geohash: Option<String> = None;

        loop {
            match reader.next(false) {
                TlvStep::End => break,
                TlvStep::Malformed => return Err(WireError::MalformedTlv),
                TlvStep::Entry { tag, value } => match tag {
                    TLV_EPOCH => {
                        let raw: [u8; 4] =
                            value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        epoch = Some(u32::from_be_bytes(raw));
                    }
                    TLV_TAG_BLOCK => {
                        let block: [u8; ANNOUNCE_V2_TAG_BLOCK_SIZE] =
                            value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        tag_block = Some(block);
                    }
                    TLV_CAPABILITIES => {
                        let caps = PeerCapabilities::decode_canonical(value)
                            .ok_or(WireError::MalformedTlv)?;
                        capabilities = Some(caps);
                    }
                    TLV_BRIDGE_GEOHASH => {
                        if value.len() > ANNOUNCE_V2_MAX_BRIDGE_GEOHASH_LEN {
                            return Err(WireError::MalformedTlv);
                        }
                        let text = std::str::from_utf8(value)
                            .map_err(|_| WireError::InvalidPayload("invalid UTF-8 bridge geohash"))?;
                        bridge_geohash = Some(text.to_string());
                    }
                    _ => {}
                },
            }
        }

        Ok(Self {
            epoch: epoch.ok_or(WireError::MissingRequiredField("epoch"))?,
            tag_block: tag_block.ok_or(WireError::MissingRequiredField("tag_block"))?,
            capabilities,
            bridge_geohash,
        })
    }
}
