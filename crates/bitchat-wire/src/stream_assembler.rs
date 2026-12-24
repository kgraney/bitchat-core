//! Incremental BLE GATT notification stream framer matching iOS `BLENotificationStreamAssembler`.
//!
//! Splits concatenated / arbitrarily chunked BLE notifications back into complete wire frames
//! while enforcing:
//! - Hard 8 MiB buffer cap (`STREAM_ASSEMBLER_MAX_BUFFER_BYTES`)
//! - 250 ms inter-chunk stall reset (`STREAM_ASSEMBLER_STALL_RESET_MS`)
//! - 22-byte minimum v1 header+sender prefix
//! - Leading PKCS#7 padding discard (e.g. padding bytes trailing a prior padded frame)
//! - All-zero tail reset
//! - Amortized buffer compaction once `read_offset >= 1024 && 2 * read_offset >= buffer.len()`

use crate::packet::{expected_frame_length, FrameLengthCheck};

pub const STREAM_ASSEMBLER_MAX_BUFFER_BYTES: usize = 8 * 1024 * 1024;
pub const STREAM_ASSEMBLER_STALL_RESET_MS: u64 = 250;
pub const STREAM_ASSEMBLER_MIN_PREFIX_BYTES: usize = 22;
pub const STREAM_ASSEMBLER_COMPACT_MIN_OFFSET: usize = 1024;

/// Pure slice-level decision returned by [`inspect_stream_prefix`] for the head of a BLE
/// notification buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamPrefixDecision {
    NeedMoreBytes,
    DiscardLeadingPadding(usize),
    EmitFrame(usize),
    ResetStream,
}

/// Pure, allocation-free head inspection logic used by [`NotificationStreamAssembler::append_chunk`].
pub fn inspect_stream_prefix(remaining: &[u8], max_buffer_bytes: usize) -> StreamPrefixDecision {
    if remaining.is_empty() {
        return StreamPrefixDecision::NeedMoreBytes;
    }
    let first = remaining[0];
    if first != 1 && first != 2 {
        if first == 0 {
            return StreamPrefixDecision::ResetStream;
        }
        let pad_len = usize::from(first);
        if pad_len <= remaining.len() {
            let mut i = 0usize;
            while i < pad_len {
                if remaining[i] != first {
                    return StreamPrefixDecision::ResetStream;
                }
                i += 1;
            }
            return StreamPrefixDecision::DiscardLeadingPadding(pad_len);
        }
        let mut i = 0usize;
        while i < remaining.len() {
            if remaining[i] != first {
                return StreamPrefixDecision::ResetStream;
            }
            i += 1;
        }
        return StreamPrefixDecision::NeedMoreBytes;
    }

    if remaining.len() < STREAM_ASSEMBLER_MIN_PREFIX_BYTES {
        return StreamPrefixDecision::NeedMoreBytes;
    }

    match expected_frame_length(remaining) {
        FrameLengthCheck::Incomplete => StreamPrefixDecision::NeedMoreBytes,
        FrameLengthCheck::Invalid => StreamPrefixDecision::ResetStream,
        FrameLengthCheck::Length(frame_len) => {
            if frame_len > max_buffer_bytes {
                StreamPrefixDecision::ResetStream
            } else if remaining.len() < frame_len {
                StreamPrefixDecision::NeedMoreBytes
            } else {
                StreamPrefixDecision::EmitFrame(frame_len)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct NotificationStreamAssembler {
    max_buffer_bytes: usize,
    stall_reset_ms: u64,
    buffer: Vec<u8>,
    read_offset: usize,
    last_chunk_at_ms: Option<u64>,
}

impl Default for NotificationStreamAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl NotificationStreamAssembler {
    pub fn new() -> Self {
        Self::with_limits(
            STREAM_ASSEMBLER_MAX_BUFFER_BYTES,
            STREAM_ASSEMBLER_STALL_RESET_MS,
        )
    }

    pub fn with_limits(max_buffer_bytes: usize, stall_reset_ms: u64) -> Self {
        Self {
            max_buffer_bytes: max_buffer_bytes.max(STREAM_ASSEMBLER_MIN_PREFIX_BYTES),
            stall_reset_ms,
            buffer: Vec::new(),
            read_offset: 0,
            last_chunk_at_ms: None,
        }
    }

    pub fn buffered_len(&self) -> usize {
        self.buffer.len().saturating_sub(self.read_offset)
    }

    pub fn reset(&mut self) {
        self.buffer.clear();
        self.read_offset = 0;
        self.last_chunk_at_ms = None;
    }

    /// Appends an incoming BLE notification chunk at `now_ms` and returns all complete raw frames
    /// extracted from the stream.
    pub fn append_chunk(&mut self, chunk: &[u8], now_ms: u64) -> Vec<Vec<u8>> {
        if chunk.is_empty() {
            return Vec::new();
        }
        // Reset stale partial frame on inter-chunk stall >= 250 ms.
        if self.buffered_len() > 0 {
            if let Some(last) = self.last_chunk_at_ms {
                if now_ms.saturating_sub(last) >= self.stall_reset_ms {
                    self.buffer.clear();
                    self.read_offset = 0;
                }
            }
        }

        // Enforce hard buffer ceiling (8 MiB default).
        if self.buffered_len().saturating_add(chunk.len()) > self.max_buffer_bytes {
            self.reset();
            if chunk.len() > self.max_buffer_bytes {
                return Vec::new();
            }
        }

        self.buffer.extend_from_slice(chunk);
        self.last_chunk_at_ms = Some(now_ms);

        let mut frames = Vec::new();
        loop {
            let remaining = &self.buffer[self.read_offset..];
            match inspect_stream_prefix(remaining, self.max_buffer_bytes) {
                StreamPrefixDecision::NeedMoreBytes => break,
                StreamPrefixDecision::DiscardLeadingPadding(n) => {
                    self.read_offset += n;
                }
                StreamPrefixDecision::EmitFrame(frame_len) => {
                    frames.push(remaining[..frame_len].to_vec());
                    self.read_offset += frame_len;
                }
                StreamPrefixDecision::ResetStream => {
                    self.buffer.clear();
                    self.read_offset = 0;
                    break;
                }
            }
        }

        // Compact buffer when fully drained or past the compaction watermark.
        if self.read_offset >= self.buffer.len() {
            self.buffer.clear();
            self.read_offset = 0;
        } else if self.read_offset >= STREAM_ASSEMBLER_COMPACT_MIN_OFFSET
            && self.read_offset.saturating_mul(2) >= self.buffer.len()
        {
            self.buffer.drain(..self.read_offset);
            self.read_offset = 0;
        }

        frames
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message_type::MessageType;
    use crate::packet::{decode, encode, BitchatPacket};

    fn sample_packet(payload: &[u8]) -> BitchatPacket {
        BitchatPacket {
            version: 1,
            packet_type: MessageType::Message.as_u8(),
            sender_id: vec![0x11; 8],
            recipient_id: None,
            timestamp: 10_000,
            payload: payload.to_vec(),
            signature: None,
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        }
    }

    #[test]
    fn reassembles_split_concatenated_padded_and_stalled_streams() {
        let p1 = sample_packet(b"first-message");
        let p2 = sample_packet(b"second-message-padded");
        let raw1 = encode(&p1, true).unwrap(); // PKCS#7 padded
        let raw2 = encode(&p2, false).unwrap();

        let mut combined = Vec::new();
        combined.extend_from_slice(&raw1);
        combined.extend_from_slice(&raw2);
        combined.extend_from_slice(&[0u8; 8]); // trailing zeros

        let mut asm = NotificationStreamAssembler::new();
        let mut extracted = Vec::new();
        for (idx, chunk) in combined.chunks(19).enumerate() {
            extracted.extend(asm.append_chunk(chunk, 1_000 + (idx as u64) * 20));
        }
        assert_eq!(extracted.len(), 2);
        assert_eq!(decode(&extracted[0]).unwrap().payload, b"first-message");
        assert_eq!(
            decode(&extracted[1]).unwrap().payload,
            b"second-message-padded"
        );
        assert_eq!(asm.buffered_len(), 0);

        // Stall >= 250ms resets partial frame cleanly before next frame arrives.
        assert!(asm.append_chunk(&raw2[..10], 5_000).is_empty());
        assert_eq!(asm.buffered_len(), 10);
        let after_stall = asm.append_chunk(&raw2, 5_000 + STREAM_ASSEMBLER_STALL_RESET_MS);
        assert_eq!(after_stall.len(), 1);
        assert_eq!(
            decode(&after_stall[0]).unwrap().payload,
            b"second-message-padded"
        );

        // Oversized chunk exceeding max buffer cap resets and returns empty.
        let mut tiny = NotificationStreamAssembler::with_limits(64, 250);
        assert!(tiny.append_chunk(&[1u8; 100], 1_000).is_empty());
        assert_eq!(tiny.buffered_len(), 0);
    }
}
