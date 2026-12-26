use std::sync::Mutex;

use bitchat_wire as wire;

pub mod board;
pub mod bridge;
pub mod cashu_wallet;
pub mod chat_text;
pub mod crypto;
pub mod dm_pipeline;
pub mod favorites;
pub mod groups;
pub mod identity_backup;
pub mod ios_parity;
pub mod nostr;
pub mod place_feed;
pub mod privacy;
pub mod protocol;
pub mod push;
pub mod relay_admission;
pub mod relay_reliability;
pub mod social;
pub mod triband;
pub mod vouch;

uniffi::setup_scaffolding!();

/// Wire-level encoding/decoding errors surfaced cleanly to Swift, Kotlin, and Python callers.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum WireError {
    #[error("unsupported packet version: {version}")]
    InvalidVersion { version: u8 },
    #[error("invalid packet header")]
    InvalidHeader,
    #[error("truncated wire frame")]
    TruncatedFrame,
    #[error("unexpected trailing bytes after frame")]
    TrailingBytes,
    #[error("payload length {actual} exceeds limit {limit}")]
    PayloadTooLarge { actual: u64, limit: u64 },
    #[error("invalid source route")]
    InvalidRoute,
    #[error("compressed payload is invalid or could not be decompressed")]
    CompressionError,
    #[error(
        "declared decompressed size {declared} from {compressed} bytes exceeds {max_ratio}x limit"
    )]
    DecompressionRatioExceeded {
        declared: u64,
        compressed: u64,
        max_ratio: u64,
    },
    #[error("decompressed size {actual} did not match declared size {declared}")]
    DecompressionSizeMismatch { declared: u64, actual: u64 },
    #[error("malformed TLV stream")]
    MalformedTlv,
    #[error("duplicate TLV tag: {tag}")]
    DuplicateTlv { tag: u8 },
    #[error("missing required field: {field}")]
    MissingRequiredField { field: String },
    #[error("unknown type byte: {raw_type}")]
    UnknownType { raw_type: u8 },
    #[error("invalid fragment metadata or bounds")]
    InvalidFragment,
    #[error("invalid payload: {reason}")]
    InvalidPayload { reason: String },
}

impl From<wire::WireError> for WireError {
    fn from(err: wire::WireError) -> Self {
        match err {
            wire::WireError::InvalidVersion(version) => Self::InvalidVersion { version },
            wire::WireError::InvalidHeader => Self::InvalidHeader,
            wire::WireError::TruncatedFrame => Self::TruncatedFrame,
            wire::WireError::TrailingBytes => Self::TrailingBytes,
            wire::WireError::PayloadTooLarge { actual, limit } => Self::PayloadTooLarge {
                actual: actual as u64,
                limit: limit as u64,
            },
            wire::WireError::InvalidRoute => Self::InvalidRoute,
            wire::WireError::CompressionError => Self::CompressionError,
            wire::WireError::DecompressionRatioExceeded {
                declared,
                compressed,
                max_ratio,
            } => Self::DecompressionRatioExceeded {
                declared: declared as u64,
                compressed: compressed as u64,
                max_ratio: max_ratio as u64,
            },
            wire::WireError::DecompressionSizeMismatch { declared, actual } => {
                Self::DecompressionSizeMismatch {
                    declared: declared as u64,
                    actual: actual as u64,
                }
            }
            wire::WireError::MalformedTlv => Self::MalformedTlv,
            wire::WireError::DuplicateTlv(tag) => Self::DuplicateTlv { tag },
            wire::WireError::MissingRequiredField(field) => Self::MissingRequiredField {
                field: field.to_string(),
            },
            wire::WireError::UnknownType(raw_type) => Self::UnknownType { raw_type },
            wire::WireError::InvalidFragment => Self::InvalidFragment,
            wire::WireError::InvalidPayload(reason) => Self::InvalidPayload {
                reason: reason.to_string(),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Outer Packet (Slice 1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum WirePayloadEncoding {
    Uncompressed,
    Compressed { bytes: Vec<u8> },
}

impl From<wire::WirePayloadEncoding> for WirePayloadEncoding {
    fn from(value: wire::WirePayloadEncoding) -> Self {
        match value {
            wire::WirePayloadEncoding::Uncompressed => Self::Uncompressed,
            wire::WirePayloadEncoding::Compressed(bytes) => Self::Compressed { bytes },
        }
    }
}

impl From<WirePayloadEncoding> for wire::WirePayloadEncoding {
    fn from(value: WirePayloadEncoding) -> Self {
        match value {
            WirePayloadEncoding::Uncompressed => Self::Uncompressed,
            WirePayloadEncoding::Compressed { bytes } => Self::Compressed(bytes),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FrameLengthCheck {
    Incomplete,
    Invalid,
    Length { total_bytes: u64 },
}

impl From<wire::FrameLengthCheck> for FrameLengthCheck {
    fn from(value: wire::FrameLengthCheck) -> Self {
        match value {
            wire::FrameLengthCheck::Incomplete => Self::Incomplete,
            wire::FrameLengthCheck::Invalid => Self::Invalid,
            wire::FrameLengthCheck::Length(n) => Self::Length {
                total_bytes: n as u64,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DecodeLimits {
    pub max_media_payload_bytes: u64,
    pub max_media_deflate_ratio: u64,
}

impl From<DecodeLimits> for wire::DecodeLimits {
    fn from(value: DecodeLimits) -> Self {
        Self {
            max_media_payload_bytes: usize::try_from(value.max_media_payload_bytes)
                .unwrap_or(usize::MAX),
            max_media_deflate_ratio: usize::try_from(value.max_media_deflate_ratio)
                .unwrap_or(usize::MAX),
        }
    }
}

impl From<wire::DecodeLimits> for DecodeLimits {
    fn from(value: wire::DecodeLimits) -> Self {
        Self {
            max_media_payload_bytes: value.max_media_payload_bytes as u64,
            max_media_deflate_ratio: value.max_media_deflate_ratio as u64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BitchatPacket {
    pub version: u8,
    pub packet_type: u8,
    pub sender_id: Vec<u8>,
    pub recipient_id: Option<Vec<u8>>,
    pub timestamp: u64,
    pub payload: Vec<u8>,
    pub signature: Option<Vec<u8>>,
    pub ttl: u8,
    pub route: Option<Vec<Vec<u8>>>,
    pub is_rsr: bool,
    pub wire_payload: Option<WirePayloadEncoding>,
}

impl From<wire::BitchatPacket> for BitchatPacket {
    fn from(p: wire::BitchatPacket) -> Self {
        Self {
            version: p.version,
            packet_type: p.packet_type,
            sender_id: p.sender_id,
            recipient_id: p.recipient_id,
            timestamp: p.timestamp,
            payload: p.payload,
            signature: p.signature,
            ttl: p.ttl,
            route: p.route,
            is_rsr: p.is_rsr,
            wire_payload: p.wire_payload.map(Into::into),
        }
    }
}

impl From<BitchatPacket> for wire::BitchatPacket {
    fn from(p: BitchatPacket) -> Self {
        Self {
            version: p.version,
            packet_type: p.packet_type,
            sender_id: p.sender_id,
            recipient_id: p.recipient_id,
            timestamp: p.timestamp,
            payload: p.payload,
            signature: p.signature,
            ttl: p.ttl,
            route: p.route,
            is_rsr: p.is_rsr,
            wire_payload: p.wire_payload.map(Into::into),
        }
    }
}

// ---------------------------------------------------------------------------
// Inner Payloads, Fragmentation & Sync (Slice 2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UnknownTlv {
    pub tag: u8,
    pub value: Vec<u8>,
}

impl From<wire::UnknownTlv> for UnknownTlv {
    fn from(v: wire::UnknownTlv) -> Self {
        Self {
            tag: v.tag,
            value: v.value,
        }
    }
}

impl From<UnknownTlv> for wire::UnknownTlv {
    fn from(v: UnknownTlv) -> Self {
        Self {
            tag: v.tag,
            value: v.value,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AnnouncementPacket {
    pub nickname: String,
    pub noise_public_key: Vec<u8>,
    pub signing_public_key: Vec<u8>,
    pub direct_neighbors: Option<Vec<Vec<u8>>>,
    pub capabilities_raw: Option<u64>,
    pub bridge_geohash: Option<String>,
    pub unknown_tlvs: Vec<UnknownTlv>,
}

impl From<wire::AnnouncementPacket> for AnnouncementPacket {
    fn from(a: wire::AnnouncementPacket) -> Self {
        Self {
            nickname: a.nickname,
            noise_public_key: a.noise_public_key,
            signing_public_key: a.signing_public_key,
            direct_neighbors: a.direct_neighbors,
            capabilities_raw: a.capabilities.map(|c| c.raw_value()),
            bridge_geohash: a.bridge_geohash,
            unknown_tlvs: a.unknown_tlvs.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<AnnouncementPacket> for wire::AnnouncementPacket {
    fn from(a: AnnouncementPacket) -> Self {
        Self {
            nickname: a.nickname,
            noise_public_key: a.noise_public_key,
            signing_public_key: a.signing_public_key,
            direct_neighbors: a.direct_neighbors,
            capabilities: a.capabilities_raw.map(wire::PeerCapabilities),
            bridge_geohash: a.bridge_geohash,
            unknown_tlvs: a.unknown_tlvs.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AuthenticatedPeerStatePacket {
    pub capabilities_raw: u64,
    pub signing_public_key: Vec<u8>,
}

impl From<wire::AuthenticatedPeerStatePacket> for AuthenticatedPeerStatePacket {
    fn from(v: wire::AuthenticatedPeerStatePacket) -> Self {
        Self {
            capabilities_raw: v.capabilities.raw_value(),
            signing_public_key: v.signing_public_key,
        }
    }
}

impl From<AuthenticatedPeerStatePacket> for wire::AuthenticatedPeerStatePacket {
    fn from(v: AuthenticatedPeerStatePacket) -> Self {
        Self {
            capabilities: wire::PeerCapabilities(v.capabilities_raw),
            signing_public_key: v.signing_public_key,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NoisePayloadType {
    PrivateMessage,
    ReadReceipt,
    Delivered,
    GroupInvite,
    GroupKeyUpdate,
    VoiceFrame,
    VerifyChallenge,
    VerifyResponse,
    Vouch,
    PrivateFile,
    AuthenticatedPeerState,
    NostrRouteExchange,
    UwbHandshake,
    WifiBulkOffer,
    WifiBulkAccept,
}

impl From<wire::NoisePayloadType> for NoisePayloadType {
    fn from(t: wire::NoisePayloadType) -> Self {
        match t {
            wire::NoisePayloadType::PrivateMessage => Self::PrivateMessage,
            wire::NoisePayloadType::ReadReceipt => Self::ReadReceipt,
            wire::NoisePayloadType::Delivered => Self::Delivered,
            wire::NoisePayloadType::GroupInvite => Self::GroupInvite,
            wire::NoisePayloadType::GroupKeyUpdate => Self::GroupKeyUpdate,
            wire::NoisePayloadType::VoiceFrame => Self::VoiceFrame,
            wire::NoisePayloadType::VerifyChallenge => Self::VerifyChallenge,
            wire::NoisePayloadType::VerifyResponse => Self::VerifyResponse,
            wire::NoisePayloadType::Vouch => Self::Vouch,
            wire::NoisePayloadType::PrivateFile => Self::PrivateFile,
            wire::NoisePayloadType::AuthenticatedPeerState => Self::AuthenticatedPeerState,
            wire::NoisePayloadType::NostrRouteExchange => Self::NostrRouteExchange,
            wire::NoisePayloadType::UwbHandshake => Self::UwbHandshake,
            wire::NoisePayloadType::WifiBulkOffer => Self::WifiBulkOffer,
            wire::NoisePayloadType::WifiBulkAccept => Self::WifiBulkAccept,
        }
    }
}

impl From<NoisePayloadType> for wire::NoisePayloadType {
    fn from(t: NoisePayloadType) -> Self {
        match t {
            NoisePayloadType::PrivateMessage => Self::PrivateMessage,
            NoisePayloadType::ReadReceipt => Self::ReadReceipt,
            NoisePayloadType::Delivered => Self::Delivered,
            NoisePayloadType::GroupInvite => Self::GroupInvite,
            NoisePayloadType::GroupKeyUpdate => Self::GroupKeyUpdate,
            NoisePayloadType::VoiceFrame => Self::VoiceFrame,
            NoisePayloadType::VerifyChallenge => Self::VerifyChallenge,
            NoisePayloadType::VerifyResponse => Self::VerifyResponse,
            NoisePayloadType::Vouch => Self::Vouch,
            NoisePayloadType::PrivateFile => Self::PrivateFile,
            NoisePayloadType::AuthenticatedPeerState => Self::AuthenticatedPeerState,
            NoisePayloadType::NostrRouteExchange => Self::NostrRouteExchange,
            NoisePayloadType::UwbHandshake => Self::UwbHandshake,
            NoisePayloadType::WifiBulkOffer => Self::WifiBulkOffer,
            NoisePayloadType::WifiBulkAccept => Self::WifiBulkAccept,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NoisePayload {
    pub payload_type: NoisePayloadType,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PrivateMessagePacket {
    pub message_id: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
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

impl From<wire::ChatMessagePayload> for ChatMessagePayload {
    fn from(m: wire::ChatMessagePayload) -> Self {
        Self {
            id: m.id,
            sender: m.sender,
            content: m.content,
            timestamp_millis: m.timestamp_millis,
            is_relay: m.is_relay,
            is_private: m.is_private,
            original_sender: m.original_sender,
            recipient_nickname: m.recipient_nickname,
            sender_peer_id: m.sender_peer_id,
            mentions: m.mentions,
            channel: m.channel,
            is_encrypted: m.is_encrypted,
            encrypted_content: m.encrypted_content,
        }
    }
}

impl From<ChatMessagePayload> for wire::ChatMessagePayload {
    fn from(m: ChatMessagePayload) -> Self {
        Self {
            id: m.id,
            sender: m.sender,
            content: m.content,
            timestamp_millis: m.timestamp_millis,
            is_relay: m.is_relay,
            is_private: m.is_private,
            original_sender: m.original_sender,
            recipient_nickname: m.recipient_nickname,
            sender_peer_id: m.sender_peer_id,
            mentions: m.mentions,
            channel: m.channel,
            is_encrypted: m.is_encrypted,
            encrypted_content: m.encrypted_content,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FilePacket {
    pub file_name: Option<String>,
    pub file_size: Option<u64>,
    pub mime_type: Option<String>,
    pub content: Vec<u8>,
}

impl From<wire::FilePacket> for FilePacket {
    fn from(f: wire::FilePacket) -> Self {
        Self {
            file_name: f.file_name,
            file_size: f.file_size,
            mime_type: f.mime_type,
            content: f.content,
        }
    }
}

impl From<FilePacket> for wire::FilePacket {
    fn from(f: FilePacket) -> Self {
        Self {
            file_name: f.file_name,
            file_size: f.file_size,
            mime_type: f.mime_type,
            content: f.content,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FragmentPayload {
    pub fragment_id: Vec<u8>,
    pub index: u16,
    pub total: u16,
    pub original_type: u8,
    pub data: Vec<u8>,
}

impl TryFrom<FragmentPayload> for wire::FragmentPayload {
    type Error = WireError;

    fn try_from(f: FragmentPayload) -> Result<Self, Self::Error> {
        let fid: [u8; wire::FRAGMENT_ID_SIZE] = f
            .fragment_id
            .try_into()
            .map_err(|_| WireError::InvalidFragment)?;
        Ok(Self {
            fragment_id: fid,
            index: f.index,
            total: f.total,
            original_type: f.original_type,
            data: f.data,
        })
    }
}

impl From<wire::FragmentPayload> for FragmentPayload {
    fn from(f: wire::FragmentPayload) -> Self {
        Self {
            fragment_id: f.fragment_id.to_vec(),
            index: f.index,
            total: f.total,
            original_type: f.original_type,
            data: f.data,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ReassemblyStatus {
    InProgress {
        fragment_id: Vec<u8>,
        received: u16,
        total: u16,
    },
    Duplicate {
        fragment_id: Vec<u8>,
    },
    Completed {
        fragment_id: Vec<u8>,
        original_type: u8,
        frame_bytes: Vec<u8>,
    },
}

impl From<wire::ReassemblyStatus> for ReassemblyStatus {
    fn from(s: wire::ReassemblyStatus) -> Self {
        match s {
            wire::ReassemblyStatus::InProgress {
                fragment_id,
                received,
                total,
            } => Self::InProgress {
                fragment_id: fragment_id.to_vec(),
                received,
                total,
            },
            wire::ReassemblyStatus::Duplicate { fragment_id } => Self::Duplicate {
                fragment_id: fragment_id.to_vec(),
            },
            wire::ReassemblyStatus::Completed {
                fragment_id,
                original_type,
                frame_bytes,
            } => Self::Completed {
                fragment_id: fragment_id.to_vec(),
                original_type,
                frame_bytes,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FragmentReassemblerPolicy {
    pub limits: DecodeLimits,
    pub max_streams: u32,
    pub max_total_buffered_bytes: u64,
    pub per_entry_overhead_bytes: u32,
    pub stream_ttl_ms: u64,
    pub max_assembly_lifetime_ms: u64,
    pub evict_on_full: bool,
}

impl From<FragmentReassemblerPolicy> for wire::FragmentReassemblerPolicy {
    fn from(p: FragmentReassemblerPolicy) -> Self {
        Self {
            limits: p.limits.into(),
            max_streams: p.max_streams as usize,
            max_total_buffered_bytes: usize::try_from(p.max_total_buffered_bytes)
                .unwrap_or(usize::MAX),
            per_entry_overhead_bytes: p.per_entry_overhead_bytes as usize,
            stream_ttl_ms: p.stream_ttl_ms,
            max_assembly_lifetime_ms: p.max_assembly_lifetime_ms,
            evict_on_full: p.evict_on_full,
        }
    }
}

impl From<wire::FragmentReassemblerPolicy> for FragmentReassemblerPolicy {
    fn from(p: wire::FragmentReassemblerPolicy) -> Self {
        Self {
            limits: p.limits.into(),
            max_streams: p.max_streams as u32,
            max_total_buffered_bytes: p.max_total_buffered_bytes as u64,
            per_entry_overhead_bytes: p.per_entry_overhead_bytes as u32,
            stream_ttl_ms: p.stream_ttl_ms,
            max_assembly_lifetime_ms: p.max_assembly_lifetime_ms,
            evict_on_full: p.evict_on_full,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ActiveFragmentStreamInfo {
    pub sender_id: Vec<u8>,
    pub fragment_id: Vec<u8>,
    pub original_type: u8,
    pub received: u16,
    pub total: u16,
    pub payload_bytes: u64,
    pub charged_bytes: u64,
    pub created_at_ms: u64,
    pub last_updated_ms: u64,
}

impl From<wire::ActiveFragmentStreamInfo> for ActiveFragmentStreamInfo {
    fn from(info: wire::ActiveFragmentStreamInfo) -> Self {
        Self {
            sender_id: info.sender_id.to_vec(),
            fragment_id: info.fragment_id.to_vec(),
            original_type: info.original_type,
            received: info.received,
            total: info.total,
            payload_bytes: info.payload_bytes as u64,
            charged_bytes: info.charged_bytes as u64,
            created_at_ms: info.created_at_ms,
            last_updated_ms: info.last_updated_ms,
        }
    }
}

/// Thread-safe stateful fragment reassembler exported to Swift, Kotlin, and Python.
#[derive(uniffi::Object)]
pub struct FragmentReassembler {
    inner: Mutex<wire::FragmentReassembler>,
}

#[uniffi::export]
impl FragmentReassembler {
    #[uniffi::constructor]
    pub fn new(limits: DecodeLimits, max_streams: u32, stream_ttl_ms: u64) -> Self {
        Self {
            inner: Mutex::new(wire::FragmentReassembler::new(
                limits.into(),
                max_streams as usize,
                stream_ttl_ms,
            )),
        }
    }

    #[uniffi::constructor]
    pub fn canonical() -> Self {
        Self {
            inner: Mutex::new(wire::FragmentReassembler::canonical()),
        }
    }

    #[uniffi::constructor]
    pub fn android_compat() -> Self {
        Self {
            inner: Mutex::new(wire::FragmentReassembler::android_compat()),
        }
    }

    #[uniffi::constructor]
    pub fn with_policy(policy: FragmentReassemblerPolicy) -> Self {
        Self {
            inner: Mutex::new(wire::FragmentReassembler::with_policy(policy.into())),
        }
    }

    pub fn insert(
        &self,
        fragment: FragmentPayload,
        now_ms: u64,
    ) -> Result<ReassemblyStatus, WireError> {
        let inner_frag: wire::FragmentPayload = fragment.try_into()?;
        let mut guard = self.inner.lock().unwrap();
        guard
            .insert(inner_frag, now_ms)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn insert_scoped(
        &self,
        sender_id: Vec<u8>,
        fragment: FragmentPayload,
        is_broadcast: bool,
        is_rsr: bool,
        now_ms: u64,
    ) -> Result<ReassemblyStatus, WireError> {
        let sender: [u8; wire::SENDER_ID_SIZE] = sender_id
            .try_into()
            .map_err(|_| WireError::InvalidFragment)?;
        let inner_frag: wire::FragmentPayload = fragment.try_into()?;
        let mut guard = self.inner.lock().unwrap();
        guard
            .insert_scoped(sender, inner_frag, is_broadcast, is_rsr, now_ms)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn insert_packet(
        &self,
        outer_packet: BitchatPacket,
        now_ms: u64,
    ) -> Result<Option<BitchatPacket>, WireError> {
        let inner_outer: wire::BitchatPacket = outer_packet.into();
        let mut guard = self.inner.lock().unwrap();
        guard
            .insert_packet(&inner_outer, now_ms)
            .map(|opt| opt.map(Into::into))
            .map_err(Into::into)
    }

    pub fn prune_expired(&self, now_ms: u64) -> u64 {
        let mut guard = self.inner.lock().unwrap();
        guard.prune_expired(now_ms) as u64
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap();
        guard.clear();
    }

    pub fn active_stream_count(&self) -> u64 {
        let guard = self.inner.lock().unwrap();
        guard.active_stream_count() as u64
    }

    pub fn total_buffered_bytes(&self) -> u64 {
        let guard = self.inner.lock().unwrap();
        guard.total_buffered_bytes() as u64
    }

    pub fn active_fragment_ids(&self) -> Vec<Vec<u8>> {
        let guard = self.inner.lock().unwrap();
        guard
            .active_fragment_ids()
            .into_iter()
            .map(|id| id.to_vec())
            .collect()
    }

    pub fn active_stream_infos(&self) -> Vec<ActiveFragmentStreamInfo> {
        let guard = self.inner.lock().unwrap();
        guard
            .active_stream_infos()
            .into_iter()
            .map(Into::into)
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GcsFilterParams {
    pub p: u8,
    pub m: u32,
    pub data: Vec<u8>,
    pub included_count: u64,
}

impl From<wire::GcsFilterParams> for GcsFilterParams {
    fn from(p: wire::GcsFilterParams) -> Self {
        Self {
            p: p.p,
            m: p.m,
            data: p.data,
            included_count: p.included_count as u64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RequestSyncPacket {
    pub p: u8,
    pub m: u32,
    pub data: Vec<u8>,
    pub types_raw: Option<u64>,
    pub since_timestamp: Option<u64>,
    pub fragment_id_filter: Option<String>,
}

impl From<wire::RequestSyncPacket> for RequestSyncPacket {
    fn from(r: wire::RequestSyncPacket) -> Self {
        Self {
            p: r.p,
            m: r.m,
            data: r.data,
            types_raw: r.types.map(|t| t.raw_value()),
            since_timestamp: r.since_timestamp,
            fragment_id_filter: r.fragment_id_filter,
        }
    }
}

impl From<RequestSyncPacket> for wire::RequestSyncPacket {
    fn from(r: RequestSyncPacket) -> Self {
        Self {
            p: r.p,
            m: r.m,
            data: r.data,
            types: r.types_raw.map(wire::SyncTypeFlags::from_raw),
            since_timestamp: r.since_timestamp,
            fragment_id_filter: r.fragment_id_filter,
        }
    }
}

// ---------------------------------------------------------------------------
// Exported Functions (Slice 1 + Slice 2)
// ---------------------------------------------------------------------------

#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[uniffi::export]
pub fn canonical_decode_limits() -> DecodeLimits {
    wire::DecodeLimits::canonical().into()
}

#[uniffi::export]
pub fn android_compat_decode_limits() -> DecodeLimits {
    wire::DecodeLimits::android_compat().into()
}

#[uniffi::export]
pub fn encode_packet(packet: BitchatPacket, padding: bool) -> Result<Vec<u8>, WireError> {
    let inner: wire::BitchatPacket = packet.into();
    wire::encode(&inner, padding).map_err(Into::into)
}

#[uniffi::export]
pub fn decode_packet(data: Vec<u8>) -> Result<BitchatPacket, WireError> {
    wire::decode(&data).map(Into::into).map_err(Into::into)
}

#[uniffi::export]
pub fn decode_packet_with_limits(
    data: Vec<u8>,
    limits: DecodeLimits,
) -> Result<BitchatPacket, WireError> {
    let inner_limits: wire::DecodeLimits = limits.into();
    wire::decode_with_limits(&data, &inner_limits)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn expected_frame_length(data: Vec<u8>) -> FrameLengthCheck {
    wire::expected_frame_length(&data).into()
}

#[uniffi::export]
pub fn encode_packet_for_signing(packet: BitchatPacket) -> Result<Vec<u8>, WireError> {
    let inner: wire::BitchatPacket = packet.into();
    inner.encode_for_signing().map_err(Into::into)
}

#[uniffi::export]
pub fn signing_preimages_for_verification(
    packet: BitchatPacket,
) -> Result<Vec<Vec<u8>>, WireError> {
    let inner: wire::BitchatPacket = packet.into();
    inner
        .signing_preimages_for_verification()
        .map_err(Into::into)
}

#[uniffi::export]
pub fn compute_packet_id(packet: BitchatPacket) -> Vec<u8> {
    let inner: wire::BitchatPacket = packet.into();
    wire::compute_packet_id(&inner).to_vec()
}

#[uniffi::export]
pub fn retained_payload_bytes(packet: BitchatPacket) -> u64 {
    let inner: wire::BitchatPacket = packet.into();
    inner.retained_payload_bytes() as u64
}

#[uniffi::export]
pub fn max_payload_bytes_for_type(packet_type: u8) -> u64 {
    wire::max_payload_bytes(packet_type) as u64
}

#[uniffi::export]
pub fn max_frame_bytes_for_type(packet_type: u8) -> u64 {
    wire::max_frame_bytes(packet_type) as u64
}

#[uniffi::export]
pub fn max_deflate_ratio_for_type(packet_type: u8) -> u64 {
    wire::max_deflate_ratio(packet_type) as u64
}

#[uniffi::export]
pub fn optimal_wire_block_size(data_size: u64) -> u64 {
    let Ok(sz) = usize::try_from(data_size) else {
        return data_size;
    };
    wire::optimal_block_size(sz) as u64
}

#[uniffi::export]
pub fn signing_block_size(data_size: u64) -> u64 {
    let Ok(sz) = usize::try_from(data_size) else {
        return data_size;
    };
    wire::signing_block_size(sz) as u64
}

#[uniffi::export]
pub fn pad_pkcs7(data: Vec<u8>, target_size: u64) -> Vec<u8> {
    let Ok(sz) = usize::try_from(target_size) else {
        return data;
    };
    wire::pad(&data, sz)
}

#[uniffi::export]
pub fn unpad_pkcs7(data: Vec<u8>) -> Vec<u8> {
    wire::unpad(&data)
}

#[uniffi::export]
pub fn message_type_description(packet_type: u8) -> Option<String> {
    wire::MessageType::from_u8(packet_type).map(|t| t.description().to_string())
}

// --- Peer ID & Capabilities ---

#[uniffi::export]
pub fn encode_peer_capabilities(raw_value: u64) -> Vec<u8> {
    wire::PeerCapabilities(raw_value).encode()
}

#[uniffi::export]
pub fn decode_peer_capabilities(data: Vec<u8>) -> u64 {
    wire::PeerCapabilities::decode(&data).raw_value()
}

#[uniffi::export]
pub fn decode_peer_capabilities_canonical(data: Vec<u8>) -> Option<u64> {
    wire::PeerCapabilities::decode_canonical(&data).map(|c| c.raw_value())
}

#[uniffi::export]
pub fn public_key_fingerprint(public_key: Vec<u8>) -> Vec<u8> {
    wire::public_key_fingerprint(&public_key).to_vec()
}

#[uniffi::export]
pub fn public_key_fingerprint_hex(public_key: Vec<u8>) -> String {
    wire::public_key_fingerprint_hex(&public_key)
}

#[uniffi::export]
pub fn short_peer_id_bytes(public_key: Vec<u8>) -> Vec<u8> {
    wire::short_peer_id_bytes(&public_key).to_vec()
}

#[uniffi::export]
pub fn short_peer_id_hex(public_key: Vec<u8>) -> String {
    wire::short_peer_id_hex(&public_key)
}

// --- Announcement & Authenticated Peer State ---

#[uniffi::export]
pub fn encode_announcement(packet: AnnouncementPacket) -> Result<Vec<u8>, WireError> {
    let inner: wire::AnnouncementPacket = packet.into();
    inner.encode().map_err(Into::into)
}

#[uniffi::export]
pub fn decode_announcement(data: Vec<u8>) -> Result<AnnouncementPacket, WireError> {
    wire::AnnouncementPacket::decode(&data)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn encode_authenticated_peer_state(
    packet: AuthenticatedPeerStatePacket,
) -> Result<Vec<u8>, WireError> {
    let inner: wire::AuthenticatedPeerStatePacket = packet.into();
    inner.encode().map_err(Into::into)
}

#[uniffi::export]
pub fn decode_authenticated_peer_state(
    data: Vec<u8>,
) -> Result<AuthenticatedPeerStatePacket, WireError> {
    wire::AuthenticatedPeerStatePacket::decode(&data)
        .map(Into::into)
        .map_err(Into::into)
}

// --- Noise Payload, Private Message, Chat Message & File Packet ---

#[uniffi::export]
pub fn encode_noise_payload(payload: NoisePayload) -> Vec<u8> {
    wire::NoisePayload {
        payload_type: payload.payload_type.into(),
        data: payload.data,
    }
    .encode()
}

#[uniffi::export]
pub fn decode_noise_payload(data: Vec<u8>) -> Result<NoisePayload, WireError> {
    wire::NoisePayload::decode(&data)
        .map(|p| NoisePayload {
            payload_type: p.payload_type.into(),
            data: p.data,
        })
        .map_err(Into::into)
}

#[uniffi::export]
pub fn encode_private_message(
    packet: PrivateMessagePacket,
    allow_extended_content: bool,
) -> Result<Vec<u8>, WireError> {
    wire::PrivateMessagePacket {
        message_id: packet.message_id,
        content: packet.content,
    }
    .encode(allow_extended_content)
    .map_err(Into::into)
}

#[uniffi::export]
pub fn decode_private_message(data: Vec<u8>) -> Result<PrivateMessagePacket, WireError> {
    wire::PrivateMessagePacket::decode(&data)
        .map(|p| PrivateMessagePacket {
            message_id: p.message_id,
            content: p.content,
        })
        .map_err(Into::into)
}

#[uniffi::export]
pub fn encode_chat_message(payload: ChatMessagePayload) -> Vec<u8> {
    let inner: wire::ChatMessagePayload = payload.into();
    inner.encode()
}

#[uniffi::export]
pub fn decode_chat_message(data: Vec<u8>) -> Result<ChatMessagePayload, WireError> {
    wire::ChatMessagePayload::decode(&data)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn encode_file_packet(packet: FilePacket) -> Result<Vec<u8>, WireError> {
    let inner: wire::FilePacket = packet.into();
    inner.encode().map_err(Into::into)
}

#[uniffi::export]
pub fn decode_file_packet(data: Vec<u8>) -> Result<FilePacket, WireError> {
    wire::FilePacket::decode(&data)
        .map(Into::into)
        .map_err(Into::into)
}

// --- Fragmentation ---

#[uniffi::export]
pub fn encode_fragment_payload(fragment: FragmentPayload) -> Result<Vec<u8>, WireError> {
    let inner: wire::FragmentPayload = fragment.try_into()?;
    inner.encode().map_err(Into::into)
}

#[uniffi::export]
pub fn decode_fragment_payload(data: Vec<u8>) -> Result<FragmentPayload, WireError> {
    wire::FragmentPayload::decode(&data)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn split_frame_into_fragments(
    frame_bytes: Vec<u8>,
    original_type: u8,
    fragment_id: Vec<u8>,
    chunk_size: u32,
) -> Result<Vec<FragmentPayload>, WireError> {
    let fid: [u8; wire::FRAGMENT_ID_SIZE] = fragment_id
        .try_into()
        .map_err(|_| WireError::InvalidFragment)?;
    wire::split_frame_into_fragments(&frame_bytes, original_type, fid, chunk_size as usize)
        .map(|v| v.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

#[uniffi::export]
pub fn compute_outbound_fragment_data_size(
    has_recipient: bool,
    route_hop_count: Option<u32>,
) -> Option<u32> {
    wire::compute_outbound_fragment_data_size(has_recipient, route_hop_count.map(|n| n as usize))
        .map(|n| n as u32)
}

#[uniffi::export]
pub fn plan_outbound_fragments(
    packet: BitchatPacket,
    fragment_id: Vec<u8>,
    max_fragments: u32,
    max_frame_bytes: Option<u64>,
) -> Result<Vec<BitchatPacket>, WireError> {
    let fid: [u8; wire::FRAGMENT_ID_SIZE] = fragment_id
        .try_into()
        .map_err(|_| WireError::InvalidFragment)?;
    let inner: wire::BitchatPacket = packet.into();
    let max_frame = max_frame_bytes.map(|n| usize::try_from(n).unwrap_or(usize::MAX));
    wire::plan_outbound_fragments(&inner, fid, max_fragments as usize, max_frame)
        .map(|v| v.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

// --- GCS Filter & RequestSync ---

#[uniffi::export]
pub fn gcs_derive_p(target_fpr: f64) -> u8 {
    wire::gcs_derive_p(target_fpr)
}

#[uniffi::export]
pub fn gcs_build_filter(ids: Vec<Vec<u8>>, max_bytes: u32, target_fpr: f64) -> GcsFilterParams {
    let slices: Vec<&[u8]> = ids.iter().map(|v| v.as_slice()).collect();
    wire::gcs_build_filter(&slices, max_bytes as usize, target_fpr).into()
}

#[uniffi::export]
pub fn gcs_decode_to_sorted_set(p: u8, m: u32, data: Vec<u8>) -> Vec<u64> {
    wire::gcs_decode_to_sorted_set(p, m, &data)
}

#[uniffi::export]
pub fn gcs_contains_id(sorted_values: Vec<u64>, m: u32, id: Vec<u8>) -> bool {
    wire::gcs_contains_id(&sorted_values, m, &id)
}

#[uniffi::export]
pub fn encode_request_sync(packet: RequestSyncPacket) -> Result<Vec<u8>, WireError> {
    let inner: wire::RequestSyncPacket = packet.into();
    inner.encode().map_err(Into::into)
}

#[uniffi::export]
pub fn decode_request_sync(data: Vec<u8>) -> Result<RequestSyncPacket, WireError> {
    wire::RequestSyncPacket::decode(&data)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn encode_fragment_id_filter(fragment_ids: Vec<Vec<u8>>) -> Option<String> {
    let fixed: Vec<[u8; 8]> = fragment_ids
        .into_iter()
        .filter_map(|id| id.try_into().ok())
        .collect();
    wire::RequestSyncPacket::encode_fragment_id_filter(&fixed)
}

#[uniffi::export]
pub fn decode_fragment_id_filter(filter: String) -> Vec<Vec<u8>> {
    wire::RequestSyncPacket::decode_fragment_id_filter(&filter)
        .into_iter()
        .map(|id| id.to_vec())
        .collect()
}

// ---------------------------------------------------------------------------
// Voice Burst, Nostr Carrier, Mesh Ping, Prekey Bundle, AnnounceV2, Courier
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum VoiceBurstCodec {
    AacLc16kMono,
}

impl From<VoiceBurstCodec> for wire::VoiceBurstCodec {
    fn from(c: VoiceBurstCodec) -> Self {
        match c {
            VoiceBurstCodec::AacLc16kMono => Self::AacLc16kMono,
        }
    }
}

impl From<wire::VoiceBurstCodec> for VoiceBurstCodec {
    fn from(c: wire::VoiceBurstCodec) -> Self {
        match c {
            wire::VoiceBurstCodec::AacLc16kMono => Self::AacLc16kMono,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum VoiceBurstKind {
    Start {
        codec: VoiceBurstCodec,
    },
    Frames {
        frames: Vec<Vec<u8>>,
    },
    End {
        total_data_packets: u16,
        duration_ms: u32,
    },
    Canceled,
}

impl From<VoiceBurstKind> for wire::VoiceBurstKind {
    fn from(k: VoiceBurstKind) -> Self {
        match k {
            VoiceBurstKind::Start { codec } => Self::Start {
                codec: codec.into(),
            },
            VoiceBurstKind::Frames { frames } => Self::Frames { frames },
            VoiceBurstKind::End {
                total_data_packets,
                duration_ms,
            } => Self::End {
                total_data_packets,
                duration_ms,
            },
            VoiceBurstKind::Canceled => Self::Canceled,
        }
    }
}

impl From<wire::VoiceBurstKind> for VoiceBurstKind {
    fn from(k: wire::VoiceBurstKind) -> Self {
        match k {
            wire::VoiceBurstKind::Start { codec } => Self::Start {
                codec: codec.into(),
            },
            wire::VoiceBurstKind::Frames { frames } => Self::Frames { frames },
            wire::VoiceBurstKind::End {
                total_data_packets,
                duration_ms,
            } => Self::End {
                total_data_packets,
                duration_ms,
            },
            wire::VoiceBurstKind::Canceled => Self::Canceled,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VoiceBurstPacket {
    pub burst_id: Vec<u8>,
    pub sequence: u16,
    pub kind: VoiceBurstKind,
    pub group_id: Option<Vec<u8>>,
}

impl TryFrom<VoiceBurstPacket> for wire::VoiceBurstPacket {
    type Error = WireError;

    fn try_from(p: VoiceBurstPacket) -> Result<Self, Self::Error> {
        let burst_id: [u8; wire::VOICE_BURST_ID_SIZE] =
            p.burst_id
                .try_into()
                .map_err(|_| WireError::InvalidPayload {
                    reason: "burst_id must be 8 bytes".into(),
                })?;
        let group_id = match p.group_id {
            Some(g) => Some(g.try_into().map_err(|_| WireError::InvalidPayload {
                reason: "group_id must be 16 bytes".into(),
            })?),
            None => None,
        };
        Ok(Self {
            burst_id,
            sequence: p.sequence,
            kind: p.kind.into(),
            group_id,
        })
    }
}

impl From<wire::VoiceBurstPacket> for VoiceBurstPacket {
    fn from(p: wire::VoiceBurstPacket) -> Self {
        Self {
            burst_id: p.burst_id.to_vec(),
            sequence: p.sequence,
            kind: p.kind.into(),
            group_id: p.group_id.map(|g| g.to_vec()),
        }
    }
}

#[derive(uniffi::Object)]
pub struct VoiceBurstPacketizer {
    inner: Mutex<wire::VoiceBurstPacketizer>,
}

#[uniffi::export]
impl VoiceBurstPacketizer {
    #[uniffi::constructor]
    pub fn new(
        burst_id: Vec<u8>,
        budget: u32,
        group_id: Option<Vec<u8>>,
    ) -> Result<Self, WireError> {
        let bid: [u8; wire::VOICE_BURST_ID_SIZE] =
            burst_id.try_into().map_err(|_| WireError::InvalidPayload {
                reason: "burst_id must be 8 bytes".into(),
            })?;
        let gid = match group_id {
            Some(g) => Some(g.try_into().map_err(|_| WireError::InvalidPayload {
                reason: "group_id must be 16 bytes".into(),
            })?),
            None => None,
        };
        Ok(Self {
            inner: Mutex::new(wire::VoiceBurstPacketizer::new(bid, budget as usize, gid)),
        })
    }

    pub fn add_frame(&self, frame: Vec<u8>) -> Vec<Vec<u8>> {
        self.inner.lock().unwrap().add_frame(&frame)
    }

    pub fn flush(&self) -> Vec<Vec<u8>> {
        self.inner.lock().unwrap().flush()
    }

    pub fn next_sequence(&self) -> u16 {
        self.inner.lock().unwrap().next_sequence()
    }

    pub fn data_packet_count(&self) -> u16 {
        self.inner.lock().unwrap().data_packet_count()
    }

    pub fn dropped_frame_count(&self) -> u64 {
        self.inner.lock().unwrap().dropped_frame_count()
    }
}

#[uniffi::export]
pub fn encode_voice_burst_packet(packet: VoiceBurstPacket) -> Result<Vec<u8>, WireError> {
    let inner: wire::VoiceBurstPacket = packet.try_into()?;
    inner.encode().map_err(Into::into)
}

#[uniffi::export]
pub fn decode_voice_burst_packet(data: Vec<u8>) -> Result<VoiceBurstPacket, WireError> {
    wire::VoiceBurstPacket::decode(&data)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn adts_frame_aac_16k_mono(payload: Vec<u8>) -> Result<Vec<u8>, WireError> {
    wire::adts_frame_aac_16k_mono(&payload).map_err(Into::into)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NostrCarrierDirection {
    ToGateway,
    FromGateway,
    ToBridge,
    FromBridge,
}

impl From<NostrCarrierDirection> for wire::NostrCarrierDirection {
    fn from(d: NostrCarrierDirection) -> Self {
        match d {
            NostrCarrierDirection::ToGateway => Self::ToGateway,
            NostrCarrierDirection::FromGateway => Self::FromGateway,
            NostrCarrierDirection::ToBridge => Self::ToBridge,
            NostrCarrierDirection::FromBridge => Self::FromBridge,
        }
    }
}

impl From<wire::NostrCarrierDirection> for NostrCarrierDirection {
    fn from(d: wire::NostrCarrierDirection) -> Self {
        match d {
            wire::NostrCarrierDirection::ToGateway => Self::ToGateway,
            wire::NostrCarrierDirection::FromGateway => Self::FromGateway,
            wire::NostrCarrierDirection::ToBridge => Self::ToBridge,
            wire::NostrCarrierDirection::FromBridge => Self::FromBridge,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NostrCarrierPacket {
    pub direction: NostrCarrierDirection,
    pub geohash: String,
    pub event_json: Vec<u8>,
}

impl From<NostrCarrierPacket> for wire::NostrCarrierPacket {
    fn from(p: NostrCarrierPacket) -> Self {
        Self {
            direction: p.direction.into(),
            geohash: p.geohash,
            event_json: p.event_json,
        }
    }
}

impl From<wire::NostrCarrierPacket> for NostrCarrierPacket {
    fn from(p: wire::NostrCarrierPacket) -> Self {
        Self {
            direction: p.direction.into(),
            geohash: p.geohash,
            event_json: p.event_json,
        }
    }
}

#[uniffi::export]
pub fn encode_nostr_carrier_packet(packet: NostrCarrierPacket) -> Result<Vec<u8>, WireError> {
    let inner: wire::NostrCarrierPacket = packet.into();
    inner.encode().map_err(Into::into)
}

#[uniffi::export]
pub fn decode_nostr_carrier_packet(data: Vec<u8>) -> Result<NostrCarrierPacket, WireError> {
    wire::NostrCarrierPacket::decode(&data)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_carrier_has_valid_geohash(packet: NostrCarrierPacket) -> bool {
    let inner: wire::NostrCarrierPacket = packet.into();
    inner.has_valid_geohash()
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MeshPingPayload {
    pub nonce: Vec<u8>,
    pub origin_ttl: u8,
}

#[uniffi::export]
pub fn encode_mesh_ping_payload(payload: MeshPingPayload) -> Result<Vec<u8>, WireError> {
    let nonce: [u8; wire::MESH_PING_NONCE_SIZE] =
        payload
            .nonce
            .try_into()
            .map_err(|_| WireError::InvalidPayload {
                reason: "ping nonce must be 8 bytes".into(),
            })?;
    Ok(wire::MeshPingPayload {
        nonce,
        origin_ttl: payload.origin_ttl,
    }
    .encode()
    .to_vec())
}

#[uniffi::export]
pub fn decode_mesh_ping_payload(data: Vec<u8>) -> Result<MeshPingPayload, WireError> {
    wire::MeshPingPayload::decode(&data)
        .map(|p| MeshPingPayload {
            nonce: p.nonce.to_vec(),
            origin_ttl: p.origin_ttl,
        })
        .map_err(Into::into)
}

#[uniffi::export]
pub fn mesh_ping_hop_count(origin_ttl: u8, received_ttl: u8) -> Option<u16> {
    wire::MeshPingPayload::hop_count(origin_ttl, received_ttl)
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PrekeyEntry {
    pub id: u32,
    pub public_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PrekeyBundle {
    pub noise_static_public_key: Vec<u8>,
    pub prekeys: Vec<PrekeyEntry>,
    pub generated_at: u64,
    pub signature: Vec<u8>,
}

impl TryFrom<PrekeyBundle> for wire::PrekeyBundle {
    type Error = WireError;

    fn try_from(b: PrekeyBundle) -> Result<Self, Self::Error> {
        let noise_static_public_key: [u8; wire::PREKEY_KEY_SIZE] = b
            .noise_static_public_key
            .try_into()
            .map_err(|_| WireError::InvalidPayload {
                reason: "noise_static_public_key must be 32 bytes".into(),
            })?;
        let signature: [u8; wire::PREKEY_SIGNATURE_SIZE] =
            b.signature
                .try_into()
                .map_err(|_| WireError::InvalidPayload {
                    reason: "signature must be 64 bytes".into(),
                })?;
        let mut prekeys = Vec::with_capacity(b.prekeys.len());
        for p in b.prekeys {
            let pk: [u8; wire::PREKEY_KEY_SIZE] =
                p.public_key
                    .try_into()
                    .map_err(|_| WireError::InvalidPayload {
                        reason: "prekey public_key must be 32 bytes".into(),
                    })?;
            prekeys.push(wire::PrekeyEntry {
                id: p.id,
                public_key: pk,
            });
        }
        Ok(Self {
            noise_static_public_key,
            prekeys,
            generated_at: b.generated_at,
            signature,
        })
    }
}

impl From<wire::PrekeyBundle> for PrekeyBundle {
    fn from(b: wire::PrekeyBundle) -> Self {
        Self {
            noise_static_public_key: b.noise_static_public_key.to_vec(),
            prekeys: b
                .prekeys
                .into_iter()
                .map(|p| PrekeyEntry {
                    id: p.id,
                    public_key: p.public_key.to_vec(),
                })
                .collect(),
            generated_at: b.generated_at,
            signature: b.signature.to_vec(),
        }
    }
}

#[uniffi::export]
pub fn encode_prekey_bundle(bundle: PrekeyBundle) -> Result<Vec<u8>, WireError> {
    let inner: wire::PrekeyBundle = bundle.try_into()?;
    inner.encode().map_err(Into::into)
}

#[uniffi::export]
pub fn decode_prekey_bundle(data: Vec<u8>) -> Result<PrekeyBundle, WireError> {
    wire::PrekeyBundle::decode(&data)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn prekey_bundle_signable_bytes(bundle: PrekeyBundle) -> Result<Vec<u8>, WireError> {
    let inner: wire::PrekeyBundle = bundle.try_into()?;
    Ok(inner.signable_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AnnounceV2Packet {
    pub epoch: u32,
    pub tag_block: Vec<u8>,
    pub capabilities_raw: Option<u64>,
    pub bridge_geohash: Option<String>,
}

#[uniffi::export]
pub fn encode_announce_v2(packet: AnnounceV2Packet) -> Result<Vec<u8>, WireError> {
    let tag_block: [u8; wire::ANNOUNCE_V2_TAG_BLOCK_SIZE] =
        packet
            .tag_block
            .try_into()
            .map_err(|_| WireError::InvalidPayload {
                reason: "tag_block must be 64 bytes".into(),
            })?;
    wire::AnnounceV2Packet {
        epoch: packet.epoch,
        tag_block,
        capabilities: packet.capabilities_raw.map(wire::PeerCapabilities),
        bridge_geohash: packet.bridge_geohash,
    }
    .encode()
    .map_err(Into::into)
}

#[uniffi::export]
pub fn decode_announce_v2(data: Vec<u8>) -> Result<AnnounceV2Packet, WireError> {
    wire::AnnounceV2Packet::decode(&data)
        .map(|p| AnnounceV2Packet {
            epoch: p.epoch,
            tag_block: p.tag_block.to_vec(),
            capabilities_raw: p.capabilities.map(|c| c.raw_value()),
            bridge_geohash: p.bridge_geohash,
        })
        .map_err(Into::into)
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CourierEnvelope {
    pub recipient_tag: Vec<u8>,
    pub expiry_ms: u64,
    pub ciphertext: Vec<u8>,
    pub copies: u8,
    pub prekey_id: Option<u32>,
}

#[uniffi::export]
pub fn encode_courier_envelope(envelope: CourierEnvelope) -> Result<Vec<u8>, WireError> {
    let tag: [u8; wire::COURIER_TAG_SIZE] =
        envelope
            .recipient_tag
            .try_into()
            .map_err(|_| WireError::InvalidPayload {
                reason: "recipient_tag must be 16 bytes".into(),
            })?;
    wire::CourierEnvelope::new(
        tag,
        envelope.expiry_ms,
        envelope.ciphertext,
        envelope.copies,
        envelope.prekey_id,
    )
    .encode()
    .map_err(Into::into)
}

#[uniffi::export]
pub fn decode_courier_envelope(data: Vec<u8>) -> Result<CourierEnvelope, WireError> {
    wire::CourierEnvelope::decode(&data)
        .map(|e| CourierEnvelope {
            recipient_tag: e.recipient_tag.to_vec(),
            expiry_ms: e.expiry_ms,
            ciphertext: e.ciphertext,
            copies: e.copies,
            prekey_id: e.prekey_id,
        })
        .map_err(Into::into)
}

// ---------------------------------------------------------------------------
// Message Identities, Reactions, Replies & Remote Media Descriptor
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ParsedReaction {
    pub target_short_id: String,
    pub emoji: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ParsedReply {
    pub quoted_sender: String,
    pub quoted_snippet: String,
    pub body: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RemoteMediaKind {
    Image,
    Audio,
    File,
}

impl From<wire::RemoteMediaKind> for RemoteMediaKind {
    fn from(k: wire::RemoteMediaKind) -> Self {
        match k {
            wire::RemoteMediaKind::Image => Self::Image,
            wire::RemoteMediaKind::Audio => Self::Audio,
            wire::RemoteMediaKind::File => Self::File,
        }
    }
}

impl From<RemoteMediaKind> for wire::RemoteMediaKind {
    fn from(k: RemoteMediaKind) -> Self {
        match k {
            RemoteMediaKind::Image => Self::Image,
            RemoteMediaKind::Audio => Self::Audio,
            RemoteMediaKind::File => Self::File,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RemoteMediaDescriptor {
    pub url: String,
    pub key: String,
    pub cipher_sha256: String,
    pub plain_sha256: String,
    pub mime_type: String,
    pub file_name: String,
    pub size_bytes: u32,
}

impl From<wire::RemoteMediaDescriptor> for RemoteMediaDescriptor {
    fn from(d: wire::RemoteMediaDescriptor) -> Self {
        Self {
            url: d.url,
            key: d.key,
            cipher_sha256: d.cipher_sha256,
            plain_sha256: d.plain_sha256,
            mime_type: d.mime_type,
            file_name: d.file_name,
            size_bytes: d.size_bytes,
        }
    }
}

impl From<RemoteMediaDescriptor> for wire::RemoteMediaDescriptor {
    fn from(d: RemoteMediaDescriptor) -> Self {
        Self {
            url: d.url,
            key: d.key,
            cipher_sha256: d.cipher_sha256,
            plain_sha256: d.plain_sha256,
            mime_type: d.mime_type,
            file_name: d.file_name,
            size_bytes: d.size_bytes,
        }
    }
}

#[uniffi::export]
pub fn mesh_message_stable_id(sender_id_hex: String, timestamp_ms: u64, content: String) -> String {
    wire::mesh_message_stable_id(&sender_id_hex, timestamp_ms, &content)
}

#[uniffi::export]
pub fn private_media_stable_id(
    sender_peer_id: String,
    recipient_peer_id: String,
    file_name: String,
) -> Option<String> {
    wire::private_media_stable_id(&sender_peer_id, &recipient_peer_id, &file_name)
}

#[uniffi::export]
pub fn is_stable_private_media_id(candidate: String) -> bool {
    wire::is_stable_private_media_id(&candidate)
}

#[uniffi::export]
pub fn encode_reaction(emoji: String, target_id: String) -> String {
    wire::encode_reaction(&emoji, &target_id)
}

#[uniffi::export]
pub fn parse_reaction(content: String) -> Option<ParsedReaction> {
    wire::parse_reaction(&content).map(|r| ParsedReaction {
        target_short_id: r.target_short_id,
        emoji: r.emoji,
    })
}

#[uniffi::export]
pub fn encode_reply(sender: String, snippet: String, body: String) -> String {
    wire::encode_reply(&sender, &snippet, &body)
}

#[uniffi::export]
pub fn encode_reply_bounded(
    sender: String,
    snippet: String,
    body: String,
    max_utf8_bytes: u32,
) -> String {
    wire::encode_reply_bounded(&sender, &snippet, &body, max_utf8_bytes as usize)
}

#[uniffi::export]
pub fn parse_reply(content: String) -> Option<ParsedReply> {
    wire::parse_reply(&content).map(|r| ParsedReply {
        quoted_sender: r.quoted_sender,
        quoted_snippet: r.quoted_snippet,
        body: r.body,
    })
}

#[uniffi::export]
pub fn reply_body_of(content: String) -> String {
    wire::reply_body_of(&content)
}

#[uniffi::export]
pub fn reply_snippet(preview: String) -> String {
    wire::reply_snippet(&preview)
}

#[uniffi::export]
pub fn reply_single_line(text: String) -> String {
    wire::reply_single_line(&text)
}

#[uniffi::export]
pub fn reply_matches_snippet(snippet: String, preview: String, raw_body: Option<String>) -> bool {
    wire::reply_matches_snippet(&snippet, &preview, raw_body.as_deref())
}

#[uniffi::export]
pub fn encode_remote_media_descriptor(
    descriptor: RemoteMediaDescriptor,
) -> Result<String, WireError> {
    let inner: wire::RemoteMediaDescriptor = descriptor.into();
    inner.encode().map_err(Into::into)
}

#[uniffi::export]
pub fn parse_remote_media_descriptor(content: String) -> Option<RemoteMediaDescriptor> {
    wire::RemoteMediaDescriptor::parse(&content).map(Into::into)
}

#[uniffi::export]
pub fn remote_media_local_file_name(descriptor: RemoteMediaDescriptor) -> String {
    let inner: wire::RemoteMediaDescriptor = descriptor.into();
    inner.local_file_name()
}

#[uniffi::export]
pub fn remote_media_kind(descriptor: RemoteMediaDescriptor) -> RemoteMediaKind {
    let inner: wire::RemoteMediaDescriptor = descriptor.into();
    inner.media_kind().into()
}

#[uniffi::export]
pub fn decode_remote_media_key(key_b64url: String) -> Option<Vec<u8>> {
    wire::decode_remote_media_key(&key_b64url).map(|k| k.to_vec())
}

// --- Cashu V3 / V4 Bounded Token Decoder ---

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CashuTokenInfo {
    pub version: String,
    pub amount: Option<i64>,
    pub unit: Option<String>,
    pub mint_host: Option<String>,
    pub memo: Option<String>,
}

impl From<wire::CashuTokenInfo> for CashuTokenInfo {
    fn from(i: wire::CashuTokenInfo) -> Self {
        Self {
            version: i.version,
            amount: i.amount,
            unit: i.unit,
            mint_host: i.mint_host,
            memo: i.memo,
        }
    }
}

#[uniffi::export]
pub fn cashu_bare_token(raw: String) -> Option<String> {
    wire::cashu_bare_token(&raw)
}

#[uniffi::export]
pub fn cashu_bare_token_with_max_len(raw: String, max_len: u32) -> Option<String> {
    wire::cashu_bare_token_with_max_len(&raw, max_len as usize)
}

#[uniffi::export]
pub fn cashu_decode_token(raw: String, strict: bool) -> Option<CashuTokenInfo> {
    wire::cashu_decode_token(&raw, strict).map(Into::into)
}

#[uniffi::export]
pub fn cashu_decode_token_with_max_len(
    raw: String,
    strict: bool,
    max_len: u32,
) -> Option<CashuTokenInfo> {
    wire::cashu_decode_token_with_max_len(&raw, strict, max_len as usize).map(Into::into)
}

#[uniffi::export]
pub fn cashu_extract_tokens(text: String, max: u32) -> Vec<String> {
    wire::cashu_extract_tokens(&text, max as usize)
}

#[uniffi::export]
pub fn cashu_wallet_uri(token: String) -> Option<String> {
    wire::cashu_wallet_uri(&token)
}

#[uniffi::export]
pub fn cashu_web_redeem_uri(token: String) -> Option<String> {
    wire::cashu_web_redeem_uri(&token)
}

// --- Media Validation, Safe Filenames & UTC Outgoing Filenames ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MediaCategory {
    Audio,
    Image,
    File,
}

impl From<wire::MediaCategory> for MediaCategory {
    fn from(c: wire::MediaCategory) -> Self {
        match c {
            wire::MediaCategory::Audio => Self::Audio,
            wire::MediaCategory::Image => Self::Image,
            wire::MediaCategory::File => Self::File,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AllowedMimeType {
    ImageJpeg,
    ImagePng,
    ImageGif,
    ImageWebp,
    AudioMp4,
    AudioM4a,
    AudioAac,
    AudioMpeg,
    AudioWav,
    AudioOgg,
    ApplicationPdf,
    ApplicationOctetStream,
}

impl From<wire::AllowedMimeType> for AllowedMimeType {
    fn from(m: wire::AllowedMimeType) -> Self {
        match m {
            wire::AllowedMimeType::ImageJpeg => Self::ImageJpeg,
            wire::AllowedMimeType::ImagePng => Self::ImagePng,
            wire::AllowedMimeType::ImageGif => Self::ImageGif,
            wire::AllowedMimeType::ImageWebp => Self::ImageWebp,
            wire::AllowedMimeType::AudioMp4 => Self::AudioMp4,
            wire::AllowedMimeType::AudioM4a => Self::AudioM4a,
            wire::AllowedMimeType::AudioAac => Self::AudioAac,
            wire::AllowedMimeType::AudioMpeg => Self::AudioMpeg,
            wire::AllowedMimeType::AudioWav => Self::AudioWav,
            wire::AllowedMimeType::AudioOgg => Self::AudioOgg,
            wire::AllowedMimeType::ApplicationPdf => Self::ApplicationPdf,
            wire::AllowedMimeType::ApplicationOctetStream => Self::ApplicationOctetStream,
        }
    }
}

impl From<AllowedMimeType> for wire::AllowedMimeType {
    fn from(m: AllowedMimeType) -> Self {
        match m {
            AllowedMimeType::ImageJpeg => Self::ImageJpeg,
            AllowedMimeType::ImagePng => Self::ImagePng,
            AllowedMimeType::ImageGif => Self::ImageGif,
            AllowedMimeType::ImageWebp => Self::ImageWebp,
            AllowedMimeType::AudioMp4 => Self::AudioMp4,
            AllowedMimeType::AudioM4a => Self::AudioM4a,
            AllowedMimeType::AudioAac => Self::AudioAac,
            AllowedMimeType::AudioMpeg => Self::AudioMpeg,
            AllowedMimeType::AudioWav => Self::AudioWav,
            AllowedMimeType::AudioOgg => Self::AudioOgg,
            AllowedMimeType::ApplicationPdf => Self::ApplicationPdf,
            AllowedMimeType::ApplicationOctetStream => Self::ApplicationOctetStream,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum IncomingFileValidationResult {
    Accepted {
        mime: AllowedMimeType,
        canonical_mime: String,
        default_extension: String,
        category: MediaCategory,
    },
    EmptyPayload,
    PayloadTooLarge {
        bytes: u64,
    },
    UnsupportedMime {
        mime_type: Option<String>,
    },
    MagicMismatch {
        mime: AllowedMimeType,
    },
}

#[uniffi::export]
pub fn media_parse_allowed_mime(raw: String) -> Option<AllowedMimeType> {
    wire::AllowedMimeType::parse(&raw).map(Into::into)
}

#[uniffi::export]
pub fn media_mime_matches_magic_bytes(mime: AllowedMimeType, data: Vec<u8>) -> bool {
    wire::AllowedMimeType::from(mime).matches_magic_bytes(&data)
}

#[uniffi::export]
pub fn media_mime_default_extension(mime: AllowedMimeType) -> String {
    wire::AllowedMimeType::from(mime)
        .default_extension()
        .to_owned()
}

#[uniffi::export]
pub fn media_mime_category(mime: AllowedMimeType) -> MediaCategory {
    wire::AllowedMimeType::from(mime).category().into()
}

#[uniffi::export]
pub fn media_validate_incoming_file_packet(file: FilePacket) -> IncomingFileValidationResult {
    let inner: wire::FilePacket = file.into();
    match wire::validate_incoming_file_packet(&inner) {
        Ok(mime) => IncomingFileValidationResult::Accepted {
            mime: mime.into(),
            canonical_mime: mime.mime_string().to_owned(),
            default_extension: mime.default_extension().to_owned(),
            category: mime.category().into(),
        },
        Err(wire::IncomingFileRejection::EmptyPayload) => {
            IncomingFileValidationResult::EmptyPayload
        }
        Err(wire::IncomingFileRejection::PayloadTooLarge { bytes }) => {
            IncomingFileValidationResult::PayloadTooLarge {
                bytes: bytes as u64,
            }
        }
        Err(wire::IncomingFileRejection::UnsupportedMime { mime_type }) => {
            IncomingFileValidationResult::UnsupportedMime { mime_type }
        }
        Err(wire::IncomingFileRejection::MagicMismatch { mime }) => {
            IncomingFileValidationResult::MagicMismatch { mime: mime.into() }
        }
    }
}

#[uniffi::export]
pub fn media_is_safe_filename(name: String) -> bool {
    wire::is_safe_media_filename(&name)
}

#[uniffi::export]
pub fn media_sanitize_incoming_filename(raw: Option<String>, mime: AllowedMimeType) -> String {
    wire::sanitize_incoming_filename(raw.as_deref(), mime.into())
}

#[uniffi::export]
pub fn media_format_utc_timestamp(unix_secs: i64) -> String {
    wire::format_utc_media_timestamp(unix_secs)
}

#[uniffi::export]
pub fn media_outgoing_image_filename(unix_secs: i64, uuid: Option<String>) -> String {
    wire::outgoing_image_filename(unix_secs, uuid.as_deref())
}

#[uniffi::export]
pub fn media_outgoing_voice_filename(unix_secs: i64, uuid: Option<String>) -> String {
    wire::outgoing_voice_filename(unix_secs, uuid.as_deref())
}

// ---------------------------------------------------------------------------
// SyncTypeFlags FFI Helpers
// ---------------------------------------------------------------------------

#[uniffi::export]
pub fn sync_type_flags_known_mask() -> u64 {
    wire::SyncTypeFlags::KNOWN_TYPE_MASK
}

#[uniffi::export]
pub fn sync_type_flags_public_messages() -> u64 {
    wire::SyncTypeFlags::PUBLIC_MESSAGES.raw_value()
}

#[uniffi::export]
pub fn sync_type_flags_fragments_and_files() -> u64 {
    wire::SyncTypeFlags::FRAGMENTS_AND_FILES.raw_value()
}

#[uniffi::export]
pub fn sync_type_flags_from_raw(raw: u64) -> u64 {
    wire::SyncTypeFlags::from_raw(raw).raw_value()
}

#[uniffi::export]
pub fn sync_type_flags_bit_for_message_type(packet_type: u8) -> Option<u8> {
    wire::MessageType::from_u8(packet_type).and_then(wire::SyncTypeFlags::bit_index_for)
}

#[uniffi::export]
pub fn sync_type_flags_from_message_types(packet_types: Vec<u8>) -> u64 {
    let mut raw = 0u64;
    for pt in packet_types {
        if let Some(bit) =
            wire::MessageType::from_u8(pt).and_then(wire::SyncTypeFlags::bit_index_for)
        {
            raw |= 1u64 << bit;
        }
    }
    wire::SyncTypeFlags::from_raw(raw).raw_value()
}

#[uniffi::export]
pub fn sync_type_flags_contains_type(flags_raw: u64, packet_type: u8) -> bool {
    wire::MessageType::from_u8(packet_type)
        .is_some_and(|mt| wire::SyncTypeFlags::from_raw(flags_raw).contains_type(mt))
}

#[uniffi::export]
pub fn sync_type_flags_encode(flags_raw: u64) -> Option<Vec<u8>> {
    wire::SyncTypeFlags::from_raw(flags_raw).encode()
}

#[uniffi::export]
pub fn sync_type_flags_decode(data: Vec<u8>) -> Option<u64> {
    wire::SyncTypeFlags::decode(&data).map(wire::SyncTypeFlags::raw_value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_slice1_and_slice2_roundtrip() {
        let reassembler = FragmentReassembler::canonical();
        let file = FilePacket {
            file_name: Some("note.m4a".into()),
            file_size: Some(2048),
            mime_type: Some("audio/mp4".into()),
            content: vec![0x5a; 2048],
        };
        let file_bytes = encode_file_packet(file.clone()).unwrap();
        let noise_bytes = encode_noise_payload(NoisePayload {
            payload_type: NoisePayloadType::PrivateFile,
            data: file_bytes,
        });
        let pkt = BitchatPacket {
            version: 2,
            packet_type: 0x11,
            sender_id: vec![0x11; 8],
            recipient_id: Some(vec![0x22; 8]),
            timestamp: 1_764_460_800_000,
            payload: noise_bytes,
            signature: None,
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };
        let frame = encode_packet(pkt, false).unwrap();
        let frags = split_frame_into_fragments(frame.clone(), 0x11, vec![0xab; 8], 200).unwrap();
        let mut completed = None;
        for f in frags {
            let encoded_f = encode_fragment_payload(f).unwrap();
            let decoded_f = decode_fragment_payload(encoded_f).unwrap();
            if let ReassemblyStatus::Completed { frame_bytes, .. } =
                reassembler.insert(decoded_f, 1_000).unwrap()
            {
                completed = Some(frame_bytes);
            }
        }
        let rx_pkt = decode_packet(completed.expect("completed")).unwrap();
        let rx_noise = decode_noise_payload(rx_pkt.payload).unwrap();
        let rx_file = decode_file_packet(rx_noise.data).unwrap();
        assert_eq!(rx_file, file);
    }
}
