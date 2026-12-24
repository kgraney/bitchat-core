use std::collections::HashMap;

use crate::error::WireError;
use crate::limits::{DecodeLimits, BROADCAST_RECIPIENT_ID, SENDER_ID_SIZE};
use crate::message_type::MessageType;
use crate::packet::{decode_with_limits, encode, BitchatPacket};

pub const FRAGMENT_HEADER_SIZE: usize = 13;
pub const FRAGMENT_ID_SIZE: usize = 8;
/// Maximum total fragments allowed in a single fragmented stream (matches iOS `BLEFragmentAssemblyBuffer`).
pub const MAX_FRAGMENT_COUNT: u16 = 10_000;
/// Packets whose unpadded wire frame fits within this BLE MTU threshold are sent unfragmented.
pub const FRAGMENT_SIZE_THRESHOLD: usize = 512;
/// Maximum chunk payload bytes per BLE fragment (512 MTU minus headers & padding).
pub const MAX_FRAGMENT_DATA_SIZE: usize = 469;
/// Hard upper bound from first fragment so slow-loris drips cannot pin reassembly slots indefinitely.
pub const DEFAULT_MAX_ASSEMBLY_LIFETIME_MS: u64 = 5 * 60_000;
/// Android fragment manager defaults (bounded global memory with map-entry overhead accounting).
pub const ANDROID_MAX_STREAMS: usize = 64;
pub const ANDROID_MAX_TOTAL_BUFFERED_BYTES: usize = 4 * 1024 * 1024;
pub const ANDROID_ENTRY_OVERHEAD_BYTES: usize = 64;

/// Sender-scoped fragment stream key preventing cross-sender stream hijacking or collision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FragmentKey {
    pub sender_id: [u8; SENDER_ID_SIZE],
    pub fragment_id: [u8; FRAGMENT_ID_SIZE],
}

/// 13-byte header + chunk payload carried inside `MessageType::Fragment (0x20)`.
///
/// Layout:
/// - `0..8`:   `fragment_id` (8 bytes)
/// - `8..10`:  `index` (uint16 big-endian, 0-based)
/// - `10..12`: `total` (uint16 big-endian, `1..=MAX_FRAGMENT_COUNT`)
/// - `12`:     `original_type` (uint8)
/// - `13..`:   chunk bytes (non-empty)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FragmentPayload {
    pub fragment_id: [u8; FRAGMENT_ID_SIZE],
    pub index: u16,
    pub total: u16,
    pub original_type: u8,
    pub data: Vec<u8>,
}

impl FragmentPayload {
    pub fn is_valid(&self) -> bool {
        self.total > 0
            && self.total <= MAX_FRAGMENT_COUNT
            && self.index < self.total
            && !self.data.is_empty()
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if !self.is_valid() {
            return Err(WireError::InvalidFragment);
        }
        let mut out = Vec::with_capacity(FRAGMENT_HEADER_SIZE + self.data.len());
        out.extend_from_slice(&self.fragment_id);
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&self.total.to_be_bytes());
        out.push(self.original_type);
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < FRAGMENT_HEADER_SIZE {
            return Err(WireError::TruncatedFrame);
        }
        let mut fragment_id = [0u8; FRAGMENT_ID_SIZE];
        fragment_id.copy_from_slice(&bytes[0..FRAGMENT_ID_SIZE]);
        let index = u16::from_be_bytes([bytes[8], bytes[9]]);
        let total = u16::from_be_bytes([bytes[10], bytes[11]]);
        let original_type = bytes[12];
        let data = bytes[FRAGMENT_HEADER_SIZE..].to_vec();

        let payload = Self {
            fragment_id,
            index,
            total,
            original_type,
            data,
        };
        if !payload.is_valid() {
            return Err(WireError::InvalidFragment);
        }
        Ok(payload)
    }
}

/// Compute the maximum fragment chunk size in bytes so that an outer fragment packet
/// (header + sender + optional recipient + optional route + 13B fragment header + 16B padding)
/// stays within the 512-byte BLE MTU and `MAX_FRAGMENT_DATA_SIZE (469)`.
///
/// Returns `None` when route overhead leaves zero or negative room for chunk data.
pub fn compute_outbound_fragment_data_size(
    has_recipient: bool,
    route_hop_count: Option<usize>,
) -> Option<usize> {
    let has_route = route_hop_count.is_some();
    let header_size: usize = if has_route { 15 } else { 13 };
    let sender_size: usize = SENDER_ID_SIZE;
    let recipient_size: usize = if has_recipient { SENDER_ID_SIZE } else { 0 };
    let route_size: usize = match route_hop_count {
        Some(hops) => 1usize.saturating_add(hops.saturating_mul(SENDER_ID_SIZE)),
        None => 0,
    };
    let padding_buffer: usize = 16;

    let packet_overhead = header_size
        .saturating_add(sender_size)
        .saturating_add(recipient_size)
        .saturating_add(route_size)
        .saturating_add(FRAGMENT_HEADER_SIZE)
        .saturating_add(padding_buffer);

    if packet_overhead >= FRAGMENT_SIZE_THRESHOLD {
        return None;
    }
    Some((FRAGMENT_SIZE_THRESHOLD - packet_overhead).min(MAX_FRAGMENT_DATA_SIZE))
}

/// Split an encoded outer frame into `FragmentPayload` chunks of at most `chunk_size` bytes.
pub fn split_frame_into_fragments(
    frame_bytes: &[u8],
    original_type: u8,
    fragment_id: [u8; FRAGMENT_ID_SIZE],
    chunk_size: usize,
) -> Result<Vec<FragmentPayload>, WireError> {
    if chunk_size == 0 || frame_bytes.is_empty() {
        return Err(WireError::InvalidFragment);
    }
    if original_type == MessageType::Fragment.as_u8() {
        return Err(WireError::InvalidFragment);
    }
    let chunks: Vec<&[u8]> = frame_bytes.chunks(chunk_size).collect();
    if chunks.is_empty() || chunks.len() > MAX_FRAGMENT_COUNT as usize {
        return Err(WireError::InvalidFragment);
    }
    let total = chunks.len() as u16;

    Ok(chunks
        .into_iter()
        .enumerate()
        .map(|(idx, chunk)| FragmentPayload {
            fragment_id,
            index: idx as u16,
            total,
            original_type,
            data: chunk.to_vec(),
        })
        .collect())
}

/// Plan outbound fragmentation for `packet`, encoding without outer padding and splitting
/// into MTU-bounded v1/v2 `MessageType::Fragment` packets when the unpadded frame exceeds
/// `FRAGMENT_SIZE_THRESHOLD (512)`.
///
/// If the encoded frame fits within `512` bytes (and within `max_frame_bytes`), returns
/// `Ok(vec![packet.clone()])`.
pub fn plan_outbound_fragments(
    packet: &BitchatPacket,
    fragment_id: [u8; FRAGMENT_ID_SIZE],
    max_fragments: usize,
    max_frame_bytes: Option<usize>,
) -> Result<Vec<BitchatPacket>, WireError> {
    if max_fragments == 0 || max_fragments > u16::MAX as usize {
        return Err(WireError::InvalidFragment);
    }
    if let Some(cap) = max_frame_bytes {
        if cap == 0 {
            return Err(WireError::InvalidFragment);
        }
    }

    let full_data = encode(packet, false)?;
    if let Some(cap) = max_frame_bytes {
        if full_data.len() > cap {
            return Err(WireError::PayloadTooLarge {
                actual: full_data.len(),
                limit: cap,
            });
        }
    }

    if full_data.len() <= FRAGMENT_SIZE_THRESHOLD {
        return Ok(vec![packet.clone()]);
    }

    let has_route = packet.route.is_some();
    let route_hops = packet.route.as_ref().map(|r| r.len());
    let max_data_size =
        compute_outbound_fragment_data_size(packet.recipient_id.is_some(), route_hops)
            .ok_or(WireError::InvalidFragment)?;

    let required_fragments = full_data.len().div_ceil(max_data_size);
    if required_fragments > max_fragments || required_fragments > MAX_FRAGMENT_COUNT as usize {
        return Err(WireError::InvalidFragment);
    }

    let payloads =
        split_frame_into_fragments(&full_data, packet.packet_type, fragment_id, max_data_size)?;
    let outer_version = if has_route { 2 } else { 1 };
    let mut packets = Vec::with_capacity(payloads.len());
    for payload in payloads {
        packets.push(BitchatPacket {
            version: outer_version,
            packet_type: MessageType::Fragment.as_u8(),
            sender_id: packet.sender_id.clone(),
            recipient_id: packet.recipient_id.clone(),
            timestamp: packet.timestamp,
            payload: payload.encode()?,
            signature: None,
            ttl: packet.ttl,
            route: packet.route.clone(),
            // Solicited sync responses are link-local (`ttl == 0`); receivers drop TTL-0
            // fragments that do not carry the RSR flag.
            is_rsr: packet.is_rsr,
            wire_payload: None,
        });
    }
    Ok(packets)
}

/// Outcome of inserting one fragment into `FragmentReassembler`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReassemblyStatus {
    /// Fragment accepted; more fragments are still needed.
    InProgress {
        fragment_id: [u8; FRAGMENT_ID_SIZE],
        received: u16,
        total: u16,
    },
    /// Fragment was already received for this stream (no new chunk buffered).
    Duplicate { fragment_id: [u8; FRAGMENT_ID_SIZE] },
    /// All fragments received and concatenated into the complete outer frame.
    Completed {
        fragment_id: [u8; FRAGMENT_ID_SIZE],
        original_type: u8,
        frame_bytes: Vec<u8>,
    },
}

/// Configurable admission, accounting, and expiration policy for `FragmentReassembler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentReassemblerPolicy {
    pub limits: DecodeLimits,
    pub max_streams: usize,
    pub max_total_buffered_bytes: usize,
    pub per_entry_overhead_bytes: usize,
    pub stream_ttl_ms: u64,
    pub max_assembly_lifetime_ms: u64,
    /// When `true` (canonical iOS policy), exceeding `max_streams` or `max_total_buffered_bytes`
    /// evicts the oldest active stream; when `false` (Android policy), new streams/chunks are
    /// rejected without evicting already-active assemblies.
    pub evict_on_full: bool,
}

impl FragmentReassemblerPolicy {
    pub const fn canonical() -> Self {
        Self {
            limits: DecodeLimits::canonical(),
            max_streams: FragmentReassembler::DEFAULT_MAX_STREAMS,
            max_total_buffered_bytes: FragmentReassembler::DEFAULT_MAX_TOTAL_BUFFERED_BYTES,
            per_entry_overhead_bytes: 0,
            stream_ttl_ms: FragmentReassembler::DEFAULT_STREAM_TTL_MS,
            max_assembly_lifetime_ms: DEFAULT_MAX_ASSEMBLY_LIFETIME_MS,
            evict_on_full: true,
        }
    }

    pub const fn android_compat() -> Self {
        Self {
            limits: DecodeLimits::canonical(),
            max_streams: ANDROID_MAX_STREAMS,
            max_total_buffered_bytes: ANDROID_MAX_TOTAL_BUFFERED_BYTES,
            per_entry_overhead_bytes: ANDROID_ENTRY_OVERHEAD_BYTES,
            stream_ttl_ms: FragmentReassembler::DEFAULT_STREAM_TTL_MS,
            max_assembly_lifetime_ms: DEFAULT_MAX_ASSEMBLY_LIFETIME_MS,
            evict_on_full: false,
        }
    }
}

/// Read-only diagnostic summary of one in-flight fragment stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveFragmentStreamInfo {
    pub sender_id: [u8; SENDER_ID_SIZE],
    pub fragment_id: [u8; FRAGMENT_ID_SIZE],
    pub original_type: u8,
    pub received: u16,
    pub total: u16,
    pub payload_bytes: usize,
    pub charged_bytes: usize,
    pub created_at_ms: u64,
    pub last_updated_ms: u64,
}

struct PendingStream {
    original_type: u8,
    total: u16,
    max_frame_bytes: usize,
    is_broadcast: bool,
    /// Cumulative raw chunk bytes (enforced against `max_frame_bytes`).
    payload_bytes: usize,
    /// Cumulative charged bytes including `per_entry_overhead_bytes` per chunk (enforced against global budget).
    charged_bytes: usize,
    created_at_ms: u64,
    last_updated_ms: u64,
    /// Map of `chunk_index -> (chunk_bytes, received_with_outer_rsr)`.
    chunks: HashMap<u16, (Vec<u8>, bool)>,
}

/// Sans-I/O, memory-bounded fragment reassembler with explicit clock expiration.
///
/// Enforces:
/// - No nested fragmentation (`original_type == Fragment` rejected)
/// - `1 <= total <= MAX_FRAGMENT_COUNT (10_000)`, `index < total`, non-empty chunk data
/// - Sender-scoped `(sender_id, fragment_id)` stream keys preventing cross-sender hijacking
/// - Per-stream ceiling `limits.max_frame_bytes(original_type)` preserving active streams on oversized chunks
/// - Global buffered-bytes ceiling (with optional per-entry map overhead accounting) & max concurrent stream count
/// - Consistent `total`, `original_type`, and `is_broadcast` across all fragments of a stream
/// - First-wins duplicate protection (differing bytes at an already-held index rejected without mutating the stream)
/// - Per-chunk `is_rsr` tracking and inner-RSR smuggling rejection in `insert_packet`
/// - Dual timeout: sliding inactivity (`stream_ttl_ms`, 30 s) and hard lifetime (`max_assembly_lifetime_ms`, 300 s)
/// - Duplicate chunks do not extend stream TTL (except matching-byte RSR upgrades)
pub struct FragmentReassembler {
    limits: DecodeLimits,
    max_streams: usize,
    max_total_buffered_bytes: usize,
    per_entry_overhead_bytes: usize,
    stream_ttl_ms: u64,
    max_assembly_lifetime_ms: u64,
    evict_on_full: bool,
    total_buffered_bytes: usize,
    streams: HashMap<FragmentKey, PendingStream>,
}

impl FragmentReassembler {
    pub const DEFAULT_MAX_STREAMS: usize = 128;
    pub const DEFAULT_MAX_TOTAL_BUFFERED_BYTES: usize = 16 * 1024 * 1024;
    pub const DEFAULT_STREAM_TTL_MS: u64 = 30_000;

    pub fn new(limits: DecodeLimits, max_streams: usize, stream_ttl_ms: u64) -> Self {
        Self::with_byte_budget(
            limits,
            max_streams,
            Self::DEFAULT_MAX_TOTAL_BUFFERED_BYTES,
            stream_ttl_ms,
        )
    }

    pub fn with_byte_budget(
        limits: DecodeLimits,
        max_streams: usize,
        max_total_buffered_bytes: usize,
        stream_ttl_ms: u64,
    ) -> Self {
        Self::with_policy(FragmentReassemblerPolicy {
            limits,
            max_streams,
            max_total_buffered_bytes,
            per_entry_overhead_bytes: 0,
            stream_ttl_ms,
            max_assembly_lifetime_ms: DEFAULT_MAX_ASSEMBLY_LIFETIME_MS.max(stream_ttl_ms),
            evict_on_full: true,
        })
    }

    pub fn with_policy(policy: FragmentReassemblerPolicy) -> Self {
        Self {
            limits: policy.limits,
            max_streams: policy.max_streams.max(1),
            max_total_buffered_bytes: policy.max_total_buffered_bytes.max(1),
            per_entry_overhead_bytes: policy.per_entry_overhead_bytes,
            stream_ttl_ms: policy.stream_ttl_ms,
            max_assembly_lifetime_ms: policy.max_assembly_lifetime_ms.max(policy.stream_ttl_ms),
            evict_on_full: policy.evict_on_full,
            total_buffered_bytes: 0,
            streams: HashMap::new(),
        }
    }

    pub fn canonical() -> Self {
        Self::with_policy(FragmentReassemblerPolicy::canonical())
    }

    pub fn android_compat() -> Self {
        Self::with_policy(FragmentReassemblerPolicy::android_compat())
    }

    pub fn active_stream_count(&self) -> usize {
        self.streams.len()
    }

    pub fn total_buffered_bytes(&self) -> usize {
        self.total_buffered_bytes
    }

    pub fn clear(&mut self) {
        self.streams.clear();
        self.total_buffered_bytes = 0;
    }

    pub fn active_fragment_ids(&self) -> Vec<[u8; FRAGMENT_ID_SIZE]> {
        let mut ids: Vec<[u8; FRAGMENT_ID_SIZE]> =
            self.streams.keys().map(|k| k.fragment_id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    pub fn active_stream_infos(&self) -> Vec<ActiveFragmentStreamInfo> {
        let mut infos: Vec<ActiveFragmentStreamInfo> = self
            .streams
            .iter()
            .map(|(k, s)| ActiveFragmentStreamInfo {
                sender_id: k.sender_id,
                fragment_id: k.fragment_id,
                original_type: s.original_type,
                received: s.chunks.len() as u16,
                total: s.total,
                payload_bytes: s.payload_bytes,
                charged_bytes: s.charged_bytes,
                created_at_ms: s.created_at_ms,
                last_updated_ms: s.last_updated_ms,
            })
            .collect();
        crate::compact_sort_unstable_by(&mut infos, |a, b| {
            (a.created_at_ms, a.fragment_id, a.sender_id).cmp(&(
                b.created_at_ms,
                b.fragment_id,
                b.sender_id,
            ))
        });
        infos
    }

    /// Evict streams whose sliding inactivity (`now_ms - last_updated_ms > stream_ttl_ms`)
    /// or hard assembly lifetime (`now_ms - created_at_ms > max_assembly_lifetime_ms`) expired.
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let ttl = self.stream_ttl_ms;
        let max_life = self.max_assembly_lifetime_ms;
        let before = self.streams.len();
        let mut reclaimed = 0usize;
        self.streams.retain(|_, s| {
            let keep = now_ms.saturating_sub(s.last_updated_ms) <= ttl
                && now_ms.saturating_sub(s.created_at_ms) <= max_life;
            if !keep {
                reclaimed = reclaimed.saturating_add(s.charged_bytes);
            }
            keep
        });
        self.total_buffered_bytes = self.total_buffered_bytes.saturating_sub(reclaimed);
        before - self.streams.len()
    }

    fn evict_oldest_stream(&mut self, protected: Option<FragmentKey>) -> bool {
        let candidate = self
            .streams
            .iter()
            .filter(|(k, _)| Some(**k) != protected)
            .min_by_key(|(_, s)| (s.created_at_ms, s.last_updated_ms))
            .map(|(&k, _)| k);
        if let Some(evict_key) = candidate {
            if let Some(removed) = self.streams.remove(&evict_key) {
                self.total_buffered_bytes = self
                    .total_buffered_bytes
                    .saturating_sub(removed.charged_bytes);
                return true;
            }
        }
        false
    }

    fn insert_scoped_inner(
        &mut self,
        sender_id: [u8; SENDER_ID_SIZE],
        fragment: FragmentPayload,
        is_broadcast: bool,
        is_rsr: bool,
        now_ms: u64,
    ) -> Result<(ReassemblyStatus, bool), WireError> {
        self.prune_expired(now_ms);

        if !fragment.is_valid() || fragment.original_type == MessageType::Fragment.as_u8() {
            return Err(WireError::InvalidFragment);
        }

        let max_bytes = self.limits.max_frame_bytes(fragment.original_type);
        if fragment.data.len() > max_bytes {
            return Err(WireError::PayloadTooLarge {
                actual: fragment.data.len(),
                limit: max_bytes,
            });
        }

        let fid = fragment.fragment_id;
        let key = FragmentKey {
            sender_id,
            fragment_id: fid,
        };

        // Single-fragment fast path: complete immediately without evicting any active transfer.
        if fragment.total == 1 {
            if let Some(existing) = self.streams.get(&key) {
                if existing.total != 1
                    || existing.original_type != fragment.original_type
                    || existing.is_broadcast != is_broadcast
                {
                    return Err(WireError::InvalidFragment);
                }
            }
            return Ok((
                ReassemblyStatus::Completed {
                    fragment_id: fid,
                    original_type: fragment.original_type,
                    frame_bytes: fragment.data,
                },
                is_rsr,
            ));
        }

        let chunk_len = fragment.data.len();
        let entry_charge = chunk_len.saturating_add(self.per_entry_overhead_bytes);

        if let Some(stream) = self.streams.get(&key) {
            if stream.total != fragment.total
                || stream.original_type != fragment.original_type
                || stream.is_broadcast != is_broadcast
            {
                return Err(WireError::InvalidFragment);
            }

            if let Some((existing_bytes, existing_rsr)) = stream.chunks.get(&fragment.index) {
                if existing_bytes.as_slice() != fragment.data.as_slice() {
                    // First-wins: differing bytes at an already-held index must be rejected
                    // without modifying the active assembly.
                    return Err(WireError::InvalidFragment);
                }
                if !existing_rsr && is_rsr {
                    let stream_mut = self.streams.get_mut(&key).unwrap();
                    if let Some((_, rsr_flag)) = stream_mut.chunks.get_mut(&fragment.index) {
                        *rsr_flag = true;
                    }
                    stream_mut.last_updated_ms = now_ms;
                }
                return Ok((ReassemblyStatus::Duplicate { fragment_id: fid }, false));
            }

            // Preserve existing assembly on oversized chunk (M9 first-wins protection).
            let next_payload_bytes = stream.payload_bytes.saturating_add(chunk_len);
            if next_payload_bytes > stream.max_frame_bytes {
                return Err(WireError::PayloadTooLarge {
                    actual: next_payload_bytes,
                    limit: max_bytes,
                });
            }

            // Enforce global buffered-byte cap without evicting this stream.
            if self.evict_on_full {
                while self.total_buffered_bytes.saturating_add(entry_charge)
                    > self.max_total_buffered_bytes
                {
                    if !self.evict_oldest_stream(Some(key)) {
                        return Err(WireError::PayloadTooLarge {
                            actual: self.total_buffered_bytes.saturating_add(entry_charge),
                            limit: self.max_total_buffered_bytes,
                        });
                    }
                }
            } else if self.total_buffered_bytes.saturating_add(entry_charge)
                > self.max_total_buffered_bytes
            {
                return Err(WireError::PayloadTooLarge {
                    actual: self.total_buffered_bytes.saturating_add(entry_charge),
                    limit: self.max_total_buffered_bytes,
                });
            }

            let stream_mut = self.streams.get_mut(&key).unwrap();
            stream_mut.payload_bytes = next_payload_bytes;
            stream_mut.charged_bytes = stream_mut.charged_bytes.saturating_add(entry_charge);
            stream_mut.last_updated_ms = now_ms;
            stream_mut
                .chunks
                .insert(fragment.index, (fragment.data, is_rsr));
            self.total_buffered_bytes = self.total_buffered_bytes.saturating_add(entry_charge);

            if stream_mut.chunks.len() == stream_mut.total as usize {
                let completed = self.streams.remove(&key).unwrap();
                self.total_buffered_bytes = self
                    .total_buffered_bytes
                    .saturating_sub(completed.charged_bytes);
                let mut frame_bytes = Vec::with_capacity(completed.payload_bytes);
                let mut all_chunks_rsr = true;
                for i in 0..completed.total {
                    if let Some((chunk, chunk_rsr)) = completed.chunks.get(&i) {
                        frame_bytes.extend_from_slice(chunk);
                        all_chunks_rsr &= *chunk_rsr;
                    } else {
                        return Err(WireError::InvalidFragment);
                    }
                }
                return Ok((
                    ReassemblyStatus::Completed {
                        fragment_id: fid,
                        original_type: completed.original_type,
                        frame_bytes,
                    },
                    all_chunks_rsr,
                ));
            }

            let received = stream_mut.chunks.len() as u16;
            let total = stream_mut.total;
            return Ok((
                ReassemblyStatus::InProgress {
                    fragment_id: fid,
                    received,
                    total,
                },
                false,
            ));
        }

        // New multi-fragment stream.
        if entry_charge > self.max_total_buffered_bytes {
            return Err(WireError::PayloadTooLarge {
                actual: entry_charge,
                limit: self.max_total_buffered_bytes,
            });
        }
        if self.evict_on_full {
            while self.streams.len() >= self.max_streams
                || self.total_buffered_bytes.saturating_add(entry_charge)
                    > self.max_total_buffered_bytes
            {
                if !self.evict_oldest_stream(None) {
                    return Err(WireError::PayloadTooLarge {
                        actual: self.total_buffered_bytes.saturating_add(entry_charge),
                        limit: self.max_total_buffered_bytes,
                    });
                }
            }
        } else {
            if self.streams.len() >= self.max_streams {
                return Err(WireError::InvalidFragment);
            }
            if self.total_buffered_bytes.saturating_add(entry_charge)
                > self.max_total_buffered_bytes
            {
                return Err(WireError::PayloadTooLarge {
                    actual: self.total_buffered_bytes.saturating_add(entry_charge),
                    limit: self.max_total_buffered_bytes,
                });
            }
        }

        let total = fragment.total;
        let mut chunks = HashMap::new();
        chunks.insert(fragment.index, (fragment.data, is_rsr));
        self.streams.insert(
            key,
            PendingStream {
                original_type: fragment.original_type,
                total,
                max_frame_bytes: max_bytes,
                is_broadcast,
                payload_bytes: chunk_len,
                charged_bytes: entry_charge,
                created_at_ms: now_ms,
                last_updated_ms: now_ms,
                chunks,
            },
        );
        self.total_buffered_bytes = self.total_buffered_bytes.saturating_add(entry_charge);

        Ok((
            ReassemblyStatus::InProgress {
                fragment_id: fid,
                received: 1,
                total,
            },
            false,
        ))
    }

    /// Insert a decoded fragment scoped to `(sender_id, fragment_id)` with explicit
    /// broadcast and outer-RSR metadata.
    pub fn insert_scoped(
        &mut self,
        sender_id: [u8; SENDER_ID_SIZE],
        fragment: FragmentPayload,
        is_broadcast: bool,
        is_rsr: bool,
        now_ms: u64,
    ) -> Result<ReassemblyStatus, WireError> {
        self.insert_scoped_inner(sender_id, fragment, is_broadcast, is_rsr, now_ms)
            .map(|(status, _)| status)
    }

    /// Insert a full outer `MessageType::Fragment` packet, enforcing sender scoping,
    /// broadcast consistency, `RequestSync` non-relayed/non-RSR rules, inner-type match,
    /// and anti-RSR-smuggling (all chunks must carry outer `is_rsr` for inner `is_rsr`).
    pub fn insert_packet(
        &mut self,
        outer: &BitchatPacket,
        now_ms: u64,
    ) -> Result<Option<BitchatPacket>, WireError> {
        if outer.packet_type != MessageType::Fragment.as_u8() {
            return Err(WireError::InvalidFragment);
        }
        let sender_id: [u8; SENDER_ID_SIZE] = outer
            .sender_id
            .as_slice()
            .try_into()
            .map_err(|_| WireError::InvalidFragment)?;
        let fragment = FragmentPayload::decode(&outer.payload)?;

        // Match iOS BLEFragmentHandler: reject relayed or RSR-flagged fragmented REQUEST_SYNC.
        if fragment.original_type == MessageType::RequestSync.as_u8()
            && (outer.ttl != 0 || outer.is_rsr)
        {
            return Err(WireError::InvalidFragment);
        }

        let is_broadcast = outer
            .recipient_id
            .as_deref()
            .is_none_or(|r| r == BROADCAST_RECIPIENT_ID);

        let (status, all_chunks_rsr) =
            self.insert_scoped_inner(sender_id, fragment, is_broadcast, outer.is_rsr, now_ms)?;

        match status {
            ReassemblyStatus::Completed {
                original_type,
                frame_bytes,
                ..
            } => {
                let mut inner = decode_with_limits(&frame_bytes, &self.limits)?;
                if inner.packet_type != original_type {
                    return Err(WireError::InvalidFragment);
                }
                if inner.is_rsr && !all_chunks_rsr {
                    return Err(WireError::InvalidFragment);
                }
                if all_chunks_rsr {
                    inner.is_rsr = true;
                }
                Ok(Some(inner))
            }
            ReassemblyStatus::InProgress { .. } | ReassemblyStatus::Duplicate { .. } => Ok(None),
        }
    }

    /// Insert a decoded fragment at timestamp `now_ms` (unscoped legacy convenience wrapper).
    pub fn insert(
        &mut self,
        fragment: FragmentPayload,
        now_ms: u64,
    ) -> Result<ReassemblyStatus, WireError> {
        self.insert_scoped([0u8; SENDER_ID_SIZE], fragment, false, false, now_ms)
    }
}
