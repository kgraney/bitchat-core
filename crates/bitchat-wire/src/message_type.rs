/// Canonical BitChat outer-packet message types shared across iOS, Android, and Rust.
///
/// Unknown future type bytes are still decodable at the outer frame layer using
/// `BitchatPacket::packet_type: u8` and bounded by `PacketPayloadLimits`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageType {
    /// "I'm here" announcement with nickname and identity TLVs.
    Announce = 0x01,
    /// Public chat message.
    Message = 0x02,
    /// "I'm leaving" departure notice.
    Leave = 0x03,
    /// Store-and-forward envelope carried by a trusted peer.
    CourierEnvelope = 0x04,

    /// Noise handshake (initiator or responder message determined by payload).
    NoiseHandshake = 0x10,
    /// Noise-encrypted transport payload (private messages, receipts, peer state, etc.).
    NoiseEncrypted = 0x11,

    /// Fragment of a larger outer frame.
    Fragment = 0x20,
    /// GCS filter-based sync request (local-only).
    RequestSync = 0x21,
    /// Binary file / audio / image payload.
    FileTransfer = 0x22,
    /// Signed geohash bulletin-board post or tombstone.
    BoardPost = 0x23,
    /// Signed batch of one-time prekeys (gossiped).
    PrekeyBundle = 0x24,
    /// Group-encrypted broadcast.
    GroupMessage = 0x25,
    /// Directed echo request (nonce + origin TTL).
    Ping = 0x26,
    /// Directed echo reply (echoed nonce + origin TTL).
    Pong = 0x27,
    /// Signed Nostr event ferried between a mesh-only peer and an internet gateway peer.
    NostrCarrier = 0x28,
    /// Ephemeral live push-to-talk burst packet (never gossip-synced).
    VoiceFrame = 0x29,
    /// Identity-free presence for rotating peer IDs.
    AnnounceV2 = 0x2C,
}

impl MessageType {
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Announce),
            0x02 => Some(Self::Message),
            0x03 => Some(Self::Leave),
            0x04 => Some(Self::CourierEnvelope),
            0x10 => Some(Self::NoiseHandshake),
            0x11 => Some(Self::NoiseEncrypted),
            0x20 => Some(Self::Fragment),
            0x21 => Some(Self::RequestSync),
            0x22 => Some(Self::FileTransfer),
            0x23 => Some(Self::BoardPost),
            0x24 => Some(Self::PrekeyBundle),
            0x25 => Some(Self::GroupMessage),
            0x26 => Some(Self::Ping),
            0x27 => Some(Self::Pong),
            0x28 => Some(Self::NostrCarrier),
            0x29 => Some(Self::VoiceFrame),
            0x2C => Some(Self::AnnounceV2),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Announce => "announce",
            Self::Message => "message",
            Self::Leave => "leave",
            Self::CourierEnvelope => "courierEnvelope",
            Self::NoiseHandshake => "noiseHandshake",
            Self::NoiseEncrypted => "noiseEncrypted",
            Self::Fragment => "fragment",
            Self::RequestSync => "requestSync",
            Self::FileTransfer => "fileTransfer",
            Self::BoardPost => "boardPost",
            Self::PrekeyBundle => "prekeyBundle",
            Self::GroupMessage => "groupMessage",
            Self::Ping => "ping",
            Self::Pong => "pong",
            Self::NostrCarrier => "nostrCarrier",
            Self::VoiceFrame => "voiceFrame",
            Self::AnnounceV2 => "announceV2",
        }
    }
}
