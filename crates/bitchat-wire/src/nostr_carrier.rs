use crate::error::WireError;
use crate::tlv::{TlvLengthWidth, TlvReader, TlvStep, TlvWriter};

pub const NOSTR_CARRIER_MAX_EVENT_JSON_BYTES: usize = 16 * 1024;
pub const NOSTR_CARRIER_MAX_GEOHASH_LENGTH: usize = 12;
pub const NOSTR_CARRIER_BRIDGE_CELL_PRECISION: usize = 6;

const TLV_DIRECTION: u8 = 0x01;
const TLV_GEOHASH: u8 = 0x02;
const TLV_EVENT_JSON: u8 = 0x03;

/// Direction of a `MessageType::NostrCarrier (0x28)` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NostrCarrierDirection {
    /// Mesh-only peer -> gateway peer (directed): publish a geohash channel event to relays.
    ToGateway = 0x01,
    /// Gateway peer -> mesh (broadcast): rebroadcast an inbound relay event onto the mesh.
    FromGateway = 0x02,
    /// Mesh-only peer -> bridge peer (directed): publish a bridge rendezvous event to relays.
    ToBridge = 0x03,
    /// Bridge peer -> mesh (broadcast): rebroadcast a remote rendezvous event onto the mesh.
    FromBridge = 0x04,
}

impl NostrCarrierDirection {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::ToGateway),
            0x02 => Some(Self::FromGateway),
            0x03 => Some(Self::ToBridge),
            0x04 => Some(Self::FromBridge),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn is_directed(self) -> bool {
        matches!(self, Self::ToGateway | Self::ToBridge)
    }

    pub const fn is_bridge(self) -> bool {
        matches!(self, Self::ToBridge | Self::FromBridge)
    }
}

/// Wire payload for `MessageType::NostrCarrier (0x28)`: a complete, locally signed Nostr event
/// ferried over the mesh between a mesh-only peer and an internet gateway or bridge peer.
///
/// Uses 2-byte big-endian TLV framing (`0x01` direction, `0x02` geohash, `0x03` event_json).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NostrCarrierPacket {
    pub direction: NostrCarrierDirection,
    pub geohash: String,
    pub event_json: Vec<u8>,
}

const fn is_geohash_base32_byte(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9'
            | b'b'..=b'h'
            | b'j'
            | b'k'
            | b'm'
            | b'n'
            | b'p'..=b'z'
    )
}

impl NostrCarrierPacket {
    pub fn validate(&self) -> Result<(), WireError> {
        let g_len = self.geohash.len();
        if g_len == 0 || g_len > NOSTR_CARRIER_MAX_GEOHASH_LENGTH {
            return Err(WireError::InvalidPayload("geohash length out of range"));
        }
        if self.event_json.is_empty() || self.event_json.len() > NOSTR_CARRIER_MAX_EVENT_JSON_BYTES
        {
            return Err(WireError::InvalidPayload("event JSON length out of range"));
        }
        Ok(())
    }

    /// Validates canonical lowercase base32 geohash (`1..=12`, exact `6` for bridge directions).
    pub fn has_valid_geohash(&self) -> bool {
        let bytes = self.geohash.as_bytes();
        if bytes.is_empty() || bytes.len() > NOSTR_CARRIER_MAX_GEOHASH_LENGTH {
            return false;
        }
        if self.direction.is_bridge() && bytes.len() != NOSTR_CARRIER_BRIDGE_CELL_PRECISION {
            return false;
        }
        let mut i = 0;
        while i < bytes.len() {
            if !is_geohash_base32_byte(bytes[i]) {
                return false;
            }
            i += 1;
        }
        true
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let mut writer = TlvWriter::with_capacity(
            TlvLengthWidth::TwoBytes,
            self.event_json.len() + self.geohash.len() + 12,
        );
        if !writer.append(TLV_DIRECTION, &[self.direction.as_u8()])
            || !writer.append(TLV_GEOHASH, self.geohash.as_bytes())
            || !writer.append(TLV_EVENT_JSON, &self.event_json)
        {
            return Err(WireError::MalformedTlv);
        }
        Ok(writer.into_bytes())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut reader = TlvReader::new(bytes, TlvLengthWidth::TwoBytes);
        let mut direction: Option<NostrCarrierDirection> = None;
        let mut geohash: Option<String> = None;
        let mut event_json: Option<Vec<u8>> = None;

        loop {
            match reader.next(false) {
                TlvStep::End => break,
                TlvStep::Malformed => return Err(WireError::MalformedTlv),
                TlvStep::Entry { tag, value } => match tag {
                    TLV_DIRECTION => {
                        if direction.is_some() {
                            return Err(WireError::DuplicateTlv(tag));
                        }
                        if value.len() != 1 {
                            return Err(WireError::MalformedTlv);
                        }
                        let d = NostrCarrierDirection::from_u8(value[0])
                            .ok_or(WireError::InvalidPayload("unknown nostr carrier direction"))?;
                        direction = Some(d);
                    }
                    TLV_GEOHASH => {
                        if geohash.is_some() {
                            return Err(WireError::DuplicateTlv(tag));
                        }
                        let s = std::str::from_utf8(value)
                            .map_err(|_| WireError::InvalidPayload("invalid UTF-8 geohash"))?;
                        geohash = Some(s.to_string());
                    }
                    TLV_EVENT_JSON => {
                        if event_json.is_some() {
                            return Err(WireError::DuplicateTlv(tag));
                        }
                        event_json = Some(value.to_vec());
                    }
                    _ => {
                        // Unknown TLV: skip for forward compatibility.
                    }
                },
            }
        }

        let pkt = Self {
            direction: direction.ok_or(WireError::MissingRequiredField("direction"))?,
            geohash: geohash.ok_or(WireError::MissingRequiredField("geohash"))?,
            event_json: event_json.ok_or(WireError::MissingRequiredField("event_json"))?,
        };
        pkt.validate()?;
        Ok(pkt)
    }
}
