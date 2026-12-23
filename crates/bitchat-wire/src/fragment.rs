use std::collections::HashMap;

use crate::error::WireError;
use crate::limits::{DecodeLimits, BROADCAST_RECIPIENT_ID, SENDER_ID_SIZE};
use crate::message_type::MessageType;
use crate::packet::{decode_with_limits, BitchatPacket};

pub const FRAGMENT_HEADER_SIZE: usize = 13;
pub const FRAGMENT_ID_SIZE: usize = 8;
/// Maximum total fragments allowed in a single fragmented stream (matches iOS `BLEFragmentAssemblyBuffer`).
pub const MAX_FRAGMENT_COUNT: u16 = 10_000;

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

struct PendingStream {
    original_type: u8,
    total: u16,
    max_frame_bytes: usize,
    is_broadcast: bool,
    buffered_bytes: usize,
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
/// - Global buffered-bytes ceiling (`DEFAULT_MAX_TOTAL_BUFFERED_BYTES = 16 MiB`) & max concurrent stream count (`128`)
/// - Consistent `total`, `original_type`, and `is_broadcast` across all fragments of a stream
/// - Per-chunk `is_rsr` tracking and inner-RSR smuggling rejection in `insert_packet`
/// - Duplicate chunks do not extend stream TTL (except matching-byte RSR upgrades)
pub struct FragmentReassembler {
    limits: DecodeLimits,
    max_streams: usize,
    max_total_buffered_bytes: usize,
    stream_ttl_ms: u64,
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
        Self {
            limits,
            max_streams: max_streams.max(1),
            max_total_buffered_bytes: max_total_buffered_bytes.max(1),
            stream_ttl_ms,
            total_buffered_bytes: 0,
            streams: HashMap::new(),
        }
    }

    pub fn canonical() -> Self {
        Self::new(
            DecodeLimits::canonical(),
            Self::DEFAULT_MAX_STREAMS,
            Self::DEFAULT_STREAM_TTL_MS,
        )
    }

    pub fn active_stream_count(&self) -> usize {
        self.streams.len()
    }

    pub fn total_buffered_bytes(&self) -> usize {
        self.total_buffered_bytes
    }

    pub fn active_fragment_ids(&self) -> Vec<[u8; FRAGMENT_ID_SIZE]> {
        let mut ids: Vec<[u8; FRAGMENT_ID_SIZE]> =
            self.streams.keys().map(|k| k.fragment_id).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Evict streams whose `now_ms - last_updated_ms > stream_ttl_ms`.
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let ttl = self.stream_ttl_ms;
        let before = self.streams.len();
        let mut reclaimed = 0usize;
        self.streams.retain(|_, s| {
            let keep = now_ms.saturating_sub(s.last_updated_ms) <= ttl;
            if !keep {
                reclaimed = reclaimed.saturating_add(s.buffered_bytes);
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
                    .saturating_sub(removed.buffered_bytes);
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

        if let Some(stream) = self.streams.get(&key) {
            if stream.total != fragment.total
                || stream.original_type != fragment.original_type
                || stream.is_broadcast != is_broadcast
            {
                return Err(WireError::InvalidFragment);
            }

            if let Some((existing_bytes, existing_rsr)) = stream.chunks.get(&fragment.index) {
                if !existing_rsr && is_rsr && existing_bytes.as_slice() == fragment.data.as_slice()
                {
                    let stream_mut = self.streams.get_mut(&key).unwrap();
                    if let Some((_, rsr_flag)) = stream_mut.chunks.get_mut(&fragment.index) {
                        *rsr_flag = true;
                    }
                    stream_mut.last_updated_ms = now_ms;
                }
                return Ok((ReassemblyStatus::Duplicate { fragment_id: fid }, false));
            }

            // Preserve existing assembly on oversized chunk (M9 first-wins protection).
            let next_buffered = stream.buffered_bytes.saturating_add(fragment.data.len());
            if next_buffered > stream.max_frame_bytes {
                return Err(WireError::PayloadTooLarge {
                    actual: next_buffered,
                    limit: max_bytes,
                });
            }

            // Enforce global buffered-byte cap without evicting this stream.
            let chunk_len = fragment.data.len();
            while self.total_buffered_bytes.saturating_add(chunk_len)
                > self.max_total_buffered_bytes
            {
                if !self.evict_oldest_stream(Some(key)) {
                    return Err(WireError::PayloadTooLarge {
                        actual: self.total_buffered_bytes.saturating_add(chunk_len),
                        limit: self.max_total_buffered_bytes,
                    });
                }
            }

            let stream_mut = self.streams.get_mut(&key).unwrap();
            stream_mut.buffered_bytes = next_buffered;
            stream_mut.last_updated_ms = now_ms;
            stream_mut
                .chunks
                .insert(fragment.index, (fragment.data, is_rsr));
            self.total_buffered_bytes = self.total_buffered_bytes.saturating_add(chunk_len);

            if stream_mut.chunks.len() == stream_mut.total as usize {
                let completed = self.streams.remove(&key).unwrap();
                self.total_buffered_bytes = self
                    .total_buffered_bytes
                    .saturating_sub(completed.buffered_bytes);
                let mut frame_bytes = Vec::with_capacity(completed.buffered_bytes);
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
        let chunk_len = fragment.data.len();
        if chunk_len > self.max_total_buffered_bytes {
            return Err(WireError::PayloadTooLarge {
                actual: chunk_len,
                limit: self.max_total_buffered_bytes,
            });
        }
        while self.streams.len() >= self.max_streams
            || self.total_buffered_bytes.saturating_add(chunk_len) > self.max_total_buffered_bytes
        {
            if !self.evict_oldest_stream(None) {
                return Err(WireError::PayloadTooLarge {
                    actual: self.total_buffered_bytes.saturating_add(chunk_len),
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
                buffered_bytes: chunk_len,
                created_at_ms: now_ms,
                last_updated_ms: now_ms,
                chunks,
            },
        );
        self.total_buffered_bytes = self.total_buffered_bytes.saturating_add(chunk_len);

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
