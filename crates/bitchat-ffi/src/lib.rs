use std::sync::Mutex;

use bitchat_wire as wire;

pub mod crypto;
pub mod nostr;
pub mod protocol;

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
            max_media_payload_bytes: value.max_media_payload_bytes as usize,
            max_media_deflate_ratio: value.max_media_deflate_ratio as usize,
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
            max_total_buffered_bytes: p.max_total_buffered_bytes as usize,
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
    wire::optimal_block_size(data_size as usize) as u64
}

#[uniffi::export]
pub fn signing_block_size(data_size: u64) -> u64 {
    wire::signing_block_size(data_size as usize) as u64
}

#[uniffi::export]
pub fn pad_pkcs7(data: Vec<u8>, target_size: u64) -> Vec<u8> {
    wire::pad(&data, target_size as usize)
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
    wire::plan_outbound_fragments(
        &inner,
        fid,
        max_fragments as usize,
        max_frame_bytes.map(|n| n as usize),
    )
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
