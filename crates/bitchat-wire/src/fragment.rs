use std::collections::HashMap;

use crate::error::WireError;
use crate::limits::DecodeLimits;
use crate::message_type::MessageType;

pub const FRAGMENT_HEADER_SIZE: usize = 13;
pub const FRAGMENT_ID_SIZE: usize = 8;

/// 13-byte header + chunk payload carried inside `MessageType::Fragment (0x20)`.
///
/// Layout:
/// - `0..8`:   `fragment_id` (8 bytes)
/// - `8..10`:  `index` (uint16 big-endian, 0-based)
/// - `10..12`: `total` (uint16 big-endian, >= 1)
/// - `12`:     `original_type` (uint8)
/// - `13..`:   chunk bytes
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
        self.total > 0 && self.index < self.total && !self.data.is_empty()
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.total == 0 || self.index >= self.total {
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

        Ok(Self {
            fragment_id,
            index,
            total,
            original_type,
            data,
        })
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
    let total = u16::try_from(chunks.len()).map_err(|_| WireError::InvalidFragment)?;
    if total == 0 {
        return Err(WireError::InvalidFragment);
    }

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
    /// Fragment was already received for this stream (no state change).
    Duplicate {
        fragment_id: [u8; FRAGMENT_ID_SIZE],
    },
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
    buffered_bytes: usize,
    created_at_ms: u64,
    last_updated_ms: u64,
    chunks: HashMap<u16, Vec<u8>>,
}

/// Sans-I/O, memory-bounded fragment reassembler with explicit clock expiration.
///
/// Enforces:
/// - No nested fragmentation (`original_type == Fragment` rejected)
/// - `total > 0`, `index < total`, non-empty chunk data
/// - Per-stream ceiling `limits.max_frame_bytes(original_type)` checked *before* buffering
/// - Consistent `total` and `original_type` across all fragments sharing a `fragment_id`
/// - Bounded concurrent stream count with LRU/stale eviction on `now_ms`
pub struct FragmentReassembler {
    limits: DecodeLimits,
    max_streams: usize,
    stream_ttl_ms: u64,
    streams: HashMap<[u8; FRAGMENT_ID_SIZE], PendingStream>,
}

impl FragmentReassembler {
    pub const DEFAULT_MAX_STREAMS: usize = 64;
    pub const DEFAULT_STREAM_TTL_MS: u64 = 30_000;

    pub fn new(limits: DecodeLimits, max_streams: usize, stream_ttl_ms: u64) -> Self {
        Self {
            limits,
            max_streams: max_streams.max(1),
            stream_ttl_ms,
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

    pub fn active_fragment_ids(&self) -> Vec<[u8; FRAGMENT_ID_SIZE]> {
        let mut ids: Vec<[u8; FRAGMENT_ID_SIZE]> = self.streams.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// Evict streams whose `last_updated_ms + stream_ttl_ms <= now_ms`.
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let ttl = self.stream_ttl_ms;
        let before = self.streams.len();
        self.streams
            .retain(|_, s| now_ms.saturating_sub(s.last_updated_ms) < ttl);
        before - self.streams.len()
    }

    /// Insert a decoded fragment at timestamp `now_ms`.
    pub fn insert(
        &mut self,
        fragment: FragmentPayload,
        now_ms: u64,
    ) -> Result<ReassemblyStatus, WireError> {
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
        if !self.streams.contains_key(&fid) {
            if self.streams.len() >= self.max_streams {
                // Evict the stalest stream to bound total memory.
                if let Some(evict_id) = self
                    .streams
                    .iter()
                    .min_by_key(|(_, s)| (s.last_updated_ms, s.created_at_ms))
                    .map(|(&k, _)| k)
                {
                    self.streams.remove(&evict_id);
                }
            }
            self.streams.insert(
                fid,
                PendingStream {
                    original_type: fragment.original_type,
                    total: fragment.total,
                    max_frame_bytes: max_bytes,
                    buffered_bytes: 0,
                    created_at_ms: now_ms,
                    last_updated_ms: now_ms,
                    chunks: HashMap::new(),
                },
            );
        }

        let stream = self.streams.get_mut(&fid).unwrap();
        if stream.total != fragment.total || stream.original_type != fragment.original_type {
            return Err(WireError::InvalidFragment);
        }

        if stream.chunks.contains_key(&fragment.index) {
            stream.last_updated_ms = now_ms;
            return Ok(ReassemblyStatus::Duplicate { fragment_id: fid });
        }

        let next_buffered = stream.buffered_bytes.saturating_add(fragment.data.len());
        if next_buffered > stream.max_frame_bytes {
            self.streams.remove(&fid);
            return Err(WireError::PayloadTooLarge {
                actual: next_buffered,
                limit: max_bytes,
            });
        }

        stream.buffered_bytes = next_buffered;
        stream.last_updated_ms = now_ms;
        stream.chunks.insert(fragment.index, fragment.data);

        if stream.chunks.len() == stream.total as usize {
            let completed = self.streams.remove(&fid).unwrap();
            let mut frame_bytes = Vec::with_capacity(completed.buffered_bytes);
            for i in 0..completed.total {
                if let Some(chunk) = completed.chunks.get(&i) {
                    frame_bytes.extend_from_slice(chunk);
                } else {
                    return Err(WireError::InvalidFragment);
                }
            }
            Ok(ReassemblyStatus::Completed {
                fragment_id: fid,
                original_type: completed.original_type,
                frame_bytes,
            })
        } else {
            Ok(ReassemblyStatus::InProgress {
                fragment_id: fid,
                received: stream.chunks.len() as u16,
                total: stream.total,
            })
        }
    }
}
