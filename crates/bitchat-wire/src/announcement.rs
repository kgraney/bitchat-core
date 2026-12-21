use crate::error::WireError;
use crate::limits::SENDER_ID_SIZE;
use crate::peer::PeerCapabilities;
use crate::tlv::{TlvLengthWidth, TlvReader, TlvStep, TlvWriter, UnknownTlv};

mod announce_tags {
    pub const NICKNAME: u8 = 0x01;
    pub const NOISE_PUBLIC_KEY: u8 = 0x02;
    pub const SIGNING_PUBLIC_KEY: u8 = 0x03;
    pub const DIRECT_NEIGHBORS: u8 = 0x04;
    pub const CAPABILITIES: u8 = 0x05;
    pub const BRIDGE_GEOHASH: u8 = 0x06;
}

/// Public mesh presence announcement (TLV payload inside `MessageType::Announce`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnouncementPacket {
    pub nickname: String,
    pub noise_public_key: Vec<u8>,
    pub signing_public_key: Vec<u8>,
    pub direct_neighbors: Option<Vec<Vec<u8>>>,
    pub capabilities: Option<PeerCapabilities>,
    pub bridge_geohash: Option<String>,
    pub unknown_tlvs: Vec<UnknownTlv>,
}

impl AnnouncementPacket {
    pub const MAX_DIRECT_NEIGHBORS: usize = 10;
    pub const MAX_BRIDGE_GEOHASH_LEN: usize = 12;

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let nick_bytes = self.nickname.as_bytes();
        if nick_bytes.len() > 255
            || self.noise_public_key.len() > 255
            || self.signing_public_key.len() > 255
        {
            return Err(WireError::InvalidPayload(
                "announcement required TLV exceeds 255 bytes",
            ));
        }

        let mut writer = TlvWriter::with_capacity(
            TlvLengthWidth::OneByte,
            6 + nick_bytes.len() + self.noise_public_key.len() + self.signing_public_key.len(),
        );
        writer.append(announce_tags::NICKNAME, nick_bytes);
        writer.append(announce_tags::NOISE_PUBLIC_KEY, &self.noise_public_key);
        writer.append(announce_tags::SIGNING_PUBLIC_KEY, &self.signing_public_key);

        if let Some(neighbors) = &self.direct_neighbors {
            if !neighbors.is_empty() {
                let mut buf = Vec::with_capacity(
                    neighbors.len().min(Self::MAX_DIRECT_NEIGHBORS) * SENDER_ID_SIZE,
                );
                for n in neighbors.iter().take(Self::MAX_DIRECT_NEIGHBORS) {
                    buf.extend_from_slice(n);
                }
                if !buf.is_empty() && buf.len() % SENDER_ID_SIZE == 0 && buf.len() <= 255 {
                    writer.append(announce_tags::DIRECT_NEIGHBORS, &buf);
                }
            }
        }

        if let Some(caps) = self.capabilities {
            let cap_bytes = caps.encode();
            if !writer.append(announce_tags::CAPABILITIES, &cap_bytes) {
                return Err(WireError::InvalidPayload(
                    "capabilities TLV exceeds 255 bytes",
                ));
            }
        }

        if let Some(cell) = &self.bridge_geohash {
            let cell_bytes = cell.as_bytes();
            if !cell_bytes.is_empty() && cell_bytes.len() <= Self::MAX_BRIDGE_GEOHASH_LEN {
                writer.append(announce_tags::BRIDGE_GEOHASH, cell_bytes);
            }
        }

        for unknown in &self.unknown_tlvs {
            if !writer.append(unknown.tag, &unknown.value) {
                return Err(WireError::InvalidPayload(
                    "unknown announcement TLV exceeds 255 bytes",
                ));
            }
        }

        Ok(writer.into_bytes())
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        let mut reader = TlvReader::new(data, TlvLengthWidth::OneByte);
        let mut nickname: Option<String> = None;
        let mut noise_public_key: Option<Vec<u8>> = None;
        let mut signing_public_key: Option<Vec<u8>> = None;
        let mut direct_neighbors: Option<Vec<Vec<u8>>> = None;
        let mut capabilities: Option<PeerCapabilities> = None;
        let mut bridge_geohash: Option<String> = None;
        let mut unknown_tlvs: Vec<UnknownTlv> = Vec::new();

        loop {
            match reader.next(true) {
                TlvStep::End => break,
                TlvStep::Malformed => return Err(WireError::MalformedTlv),
                TlvStep::Entry { tag, value } => match tag {
                    announce_tags::NICKNAME => {
                        nickname = std::str::from_utf8(value).ok().map(str::to_string);
                    }
                    announce_tags::NOISE_PUBLIC_KEY => {
                        noise_public_key = Some(value.to_vec());
                    }
                    announce_tags::SIGNING_PUBLIC_KEY => {
                        signing_public_key = Some(value.to_vec());
                    }
                    announce_tags::DIRECT_NEIGHBORS => {
                        if !value.is_empty() && value.len() % SENDER_ID_SIZE == 0 {
                            let hops = value
                                .chunks_exact(SENDER_ID_SIZE)
                                .map(|c| c.to_vec())
                                .collect();
                            direct_neighbors = Some(hops);
                        }
                    }
                    announce_tags::CAPABILITIES => {
                        capabilities = Some(PeerCapabilities::decode(value));
                    }
                    announce_tags::BRIDGE_GEOHASH => {
                        if value.len() <= Self::MAX_BRIDGE_GEOHASH_LEN {
                            bridge_geohash = std::str::from_utf8(value).ok().map(str::to_string);
                        }
                    }
                    other => {
                        unknown_tlvs.push(UnknownTlv {
                            tag: other,
                            value: value.to_vec(),
                        });
                    }
                },
            }
        }

        let Some(nickname) = nickname else {
            return Err(WireError::MissingRequiredField("nickname"));
        };
        let Some(noise_public_key) = noise_public_key else {
            return Err(WireError::MissingRequiredField("noise_public_key"));
        };
        let Some(signing_public_key) = signing_public_key else {
            return Err(WireError::MissingRequiredField("signing_public_key"));
        };

        Ok(Self {
            nickname,
            noise_public_key,
            signing_public_key,
            direct_neighbors,
            capabilities,
            bridge_geohash,
            unknown_tlvs,
        })
    }
}

/// Authoritative peer state carried inside an established Noise session (`NoisePayloadType::AuthenticatedPeerState = 0x21`).
///
/// Wire format (v1): `[version=0x01][tag][len8][value]...`
/// - `0x01`: canonical minimal little-endian `PeerCapabilities` (1..=8 bytes)
/// - `0x02`: 32-byte Ed25519 signing public key
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPeerStatePacket {
    pub capabilities: PeerCapabilities,
    pub signing_public_key: Vec<u8>,
}

impl AuthenticatedPeerStatePacket {
    pub const CURRENT_VERSION: u8 = 1;
    pub const SIGNING_PUBLIC_KEY_LEN: usize = 32;

    const TAG_CAPABILITIES: u8 = 0x01;
    const TAG_SIGNING_PUBLIC_KEY: u8 = 0x02;

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.signing_public_key.len() != Self::SIGNING_PUBLIC_KEY_LEN {
            return Err(WireError::InvalidPayload(
                "signing_public_key must be exactly 32 bytes",
            ));
        }
        let cap_bytes = self.capabilities.encode();
        if cap_bytes.is_empty() || cap_bytes.len() > 8 {
            return Err(WireError::InvalidPayload("invalid capabilities encoding"));
        }

        let mut writer = TlvWriter::with_capacity(
            TlvLengthWidth::OneByte,
            1 + 2 + cap_bytes.len() + 2 + Self::SIGNING_PUBLIC_KEY_LEN,
        );
        writer.push_raw_byte(Self::CURRENT_VERSION);
        writer.append(Self::TAG_CAPABILITIES, &cap_bytes);
        writer.append(Self::TAG_SIGNING_PUBLIC_KEY, &self.signing_public_key);
        Ok(writer.into_bytes())
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        let Some(&version) = data.first() else {
            return Err(WireError::TruncatedFrame);
        };
        if version != Self::CURRENT_VERSION {
            return Err(WireError::InvalidVersion(version));
        }

        let mut reader = TlvReader::new(&data[1..], TlvLengthWidth::OneByte);
        let mut capabilities: Option<PeerCapabilities> = None;
        let mut signing_public_key: Option<Vec<u8>> = None;

        loop {
            match reader.next(false) {
                TlvStep::End => break,
                TlvStep::Malformed => return Err(WireError::MalformedTlv),
                TlvStep::Entry { tag, value } => match tag {
                    Self::TAG_CAPABILITIES => {
                        if capabilities.is_some() {
                            return Err(WireError::DuplicateTlv(tag));
                        }
                        let Some(decoded) = PeerCapabilities::decode_canonical(value) else {
                            return Err(WireError::InvalidPayload(
                                "non-canonical PeerCapabilities in AuthenticatedPeerStatePacket",
                            ));
                        };
                        capabilities = Some(decoded);
                    }
                    Self::TAG_SIGNING_PUBLIC_KEY => {
                        if signing_public_key.is_some() {
                            return Err(WireError::DuplicateTlv(tag));
                        }
                        if value.len() != Self::SIGNING_PUBLIC_KEY_LEN {
                            return Err(WireError::InvalidPayload(
                                "signing_public_key must be 32 bytes",
                            ));
                        }
                        signing_public_key = Some(value.to_vec());
                    }
                    _ => {
                        // Unknown TLVs skipped for forward compatibility.
                    }
                },
            }
        }

        let Some(capabilities) = capabilities else {
            return Err(WireError::MissingRequiredField("capabilities"));
        };
        let Some(signing_public_key) = signing_public_key else {
            return Err(WireError::MissingRequiredField("signing_public_key"));
        };

        Ok(Self {
            capabilities,
            signing_public_key,
        })
    }
}
