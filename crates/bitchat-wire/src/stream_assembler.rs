//! Incremental BLE GATT notification stream framer matching iOS `BLENotificationStreamAssembler`.
//!
//! Splits concatenated / arbitrarily chunked BLE notifications back into complete wire frames
//! while enforcing:
//! - Hard 8 MiB buffer cap (`STREAM_ASSEMBLER_MAX_BUFFER_BYTES`)
//! - 250 ms inter-chunk stall reset (`STREAM_ASSEMBLER_STALL_RESET_MS`)
//! - 22-byte minimum v1 header+sender prefix
//! - Leading PKCS#7 padding discard (e.g. padding bytes trailing a prior padded frame), including
//!   the 1- and 2-byte pads whose value looks like a version byte
//! - Byte-by-byte resynchronization past leading junk, so a frame behind it still arrives
//! - Reset on an invalid or oversized frame header
//! - Amortized buffer compaction once `read_offset >= 1024 && 2 * read_offset >= buffer.len()`

use crate::packet::{expected_frame_length, FrameLengthCheck};
use crate::padding::optimal_block_size;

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
    /// The first byte starts neither a frame nor padding: drop it and look again.
    SkipByte,
    EmitFrame(usize),
    ResetStream,
}

/// What the bytes after a frame are, when that frame's own padding would be `01` or `02 02`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShortPaddingDecision {
    /// Not enough bytes yet to tell padding from the next frame's header.
    NeedMoreBytes,
    /// The bytes are padding: skip them.
    Skip,
    /// The bytes start the next frame.
    NotPadding,
}

/// Length of the PKCS#7 pad that follows a frame of `frame_len` bytes, if that pad could be
/// mistaken for a version byte (`01` or `02 02`); `0` otherwise.
pub const fn ambiguous_padding_len(frame_len: usize) -> usize {
    let pad = optimal_block_size(frame_len) - frame_len;
    if pad == 1 || pad == 2 {
        pad
    } else {
        0
    }
}

/// Tells a 1- or 2-byte pad apart from the header of a frame with version 1 or 2.
///
/// A header's timestamp is milliseconds in 8 big-endian bytes, so its top two bytes are zero and
/// (for any date after 2004) the third is not. Only one of the two readings can satisfy that.
pub fn inspect_short_padding(remaining: &[u8], pad: usize) -> ShortPaddingDecision {
    if pad == 0 || pad > 2 {
        return ShortPaddingDecision::NotPadding;
    }
    let mut i = 0usize;
    while i < pad && i < remaining.len() {
        if usize::from(remaining[i]) != pad {
            return ShortPaddingDecision::NotPadding;
        }
        i += 1;
    }
    if remaining.len() < pad + 5 {
        return ShortPaddingDecision::NeedMoreBytes;
    }
    // Header layout: version, type, ttl, timestamp.
    let is_version = remaining[pad] == 1 || remaining[pad] == 2;
    if is_version && remaining[pad + 3] == 0 && remaining[pad + 4] == 0 {
        ShortPaddingDecision::Skip
    } else {
        ShortPaddingDecision::NotPadding
    }
}

/// Whether bytes reached by skipping junk can be a frame header, or `None` if there are too few to
/// tell. Junk often contains `01` or `02`, and a length read from it would swallow the real frames
/// behind it, so the timestamp's top two bytes must also be zero, as in any genuine header.
pub fn resync_header_is_plausible(remaining: &[u8]) -> Option<bool> {
    let first = *remaining.first()?;
    if first != 1 && first != 2 {
        return Some(false);
    }
    // Header layout: version, type, ttl, timestamp.
    for i in [3, 4] {
        if *remaining.get(i)? != 0 {
            return Some(false);
        }
    }
    Some(true)
}

/// Pure, allocation-free head inspection logic used by [`NotificationStreamAssembler::append_chunk`].
pub fn inspect_stream_prefix(remaining: &[u8], max_buffer_bytes: usize) -> StreamPrefixDecision {
    if remaining.is_empty() {
        return StreamPrefixDecision::NeedMoreBytes;
    }
    let first = remaining[0];
    if first != 1 && first != 2 {
        if first == 0 {
            return StreamPrefixDecision::SkipByte;
        }
        let pad_len = usize::from(first);
        if pad_len <= remaining.len() {
            let mut i = 0usize;
            while i < pad_len {
                if remaining[i] != first {
                    return StreamPrefixDecision::SkipByte;
                }
                i += 1;
            }
            return StreamPrefixDecision::DiscardLeadingPadding(pad_len);
        }
        let mut i = 0usize;
        while i < remaining.len() {
            if remaining[i] != first {
                return StreamPrefixDecision::SkipByte;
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
    /// Pad length that may still follow the last emitted frame (see [`ambiguous_padding_len`]).
    pending_padding: usize,
    /// Junk was skipped and no frame has been found since.
    resyncing: bool,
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
            pending_padding: 0,
            resyncing: false,
        }
    }

    pub fn buffered_len(&self) -> usize {
        self.buffer.len().saturating_sub(self.read_offset)
    }

    pub fn reset(&mut self) {
        self.buffer.clear();
        self.read_offset = 0;
        self.last_chunk_at_ms = None;
        self.pending_padding = 0;
        self.resyncing = false;
    }

    /// Appends an incoming BLE notification chunk at `now_ms` and returns all complete raw frames
    /// extracted from the stream.
    pub fn append_chunk(&mut self, chunk: &[u8], now_ms: u64) -> Vec<Vec<u8>> {
        if chunk.is_empty() {
            return Vec::new();
        }
        // Reset stale partial frame on inter-chunk stall >= 250 ms.
        if let Some(last) = self.last_chunk_at_ms {
            if now_ms.saturating_sub(last) >= self.stall_reset_ms {
                self.reset();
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
            match inspect_short_padding(remaining, self.pending_padding) {
                ShortPaddingDecision::NeedMoreBytes => break,
                ShortPaddingDecision::Skip => {
                    self.read_offset += self.pending_padding;
                    self.pending_padding = 0;
                    continue;
                }
                ShortPaddingDecision::NotPadding => self.pending_padding = 0,
            }
            if self.resyncing && matches!(remaining.first(), Some(1 | 2)) {
                match resync_header_is_plausible(remaining) {
                    None => break,
                    Some(false) => {
                        self.read_offset += 1;
                        continue;
                    }
                    Some(true) => {}
                }
            }
            match inspect_stream_prefix(remaining, self.max_buffer_bytes) {
                StreamPrefixDecision::NeedMoreBytes => break,
                StreamPrefixDecision::DiscardLeadingPadding(n) => {
                    self.read_offset += n;
                }
                StreamPrefixDecision::SkipByte => {
                    self.read_offset += 1;
                    self.resyncing = true;
                }
                StreamPrefixDecision::EmitFrame(frame_len) => {
                    frames.push(remaining[..frame_len].to_vec());
                    self.read_offset += frame_len;
                    self.pending_padding = ambiguous_padding_len(frame_len);
                    self.resyncing = false;
                }
                // Junk that merely looks like a header: a good frame may follow it.
                StreamPrefixDecision::ResetStream if self.resyncing => {
                    self.read_offset += 1;
                }
                StreamPrefixDecision::ResetStream => {
                    self.reset();
                    self.last_chunk_at_ms = Some(now_ms);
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

    /// Unsigned broadcast frame of exactly `len` bytes before padding.
    fn frame_of_len(len: usize, padded: bool) -> Vec<u8> {
        // Pseudo-random, so the encoder keeps it uncompressed.
        let mut state = 1u32;
        let payload: Vec<u8> = (0..len - 22)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        let mut p = sample_packet(&payload);
        p.timestamp = 1_764_000_000_000;
        encode(&p, padded).unwrap()
    }

    #[test]
    fn one_and_two_byte_padding_does_not_swallow_the_next_frame() {
        for len in 240..=256 {
            let padded = frame_of_len(len, true);
            assert_eq!(padded.len(), 256);
            for next in [frame_of_len(60, false), frame_of_len(254, true)] {
                // One notification per frame, then the same bytes concatenated, then byte by byte.
                let joined = [&padded[..], &next[..], &next[..]].concat();
                let deliveries: [Vec<&[u8]>; 3] = [
                    vec![&padded, &next, &next],
                    vec![&joined],
                    joined.chunks(1).collect(),
                ];
                for chunks in deliveries {
                    let mut asm = NotificationStreamAssembler::new();
                    let frames: Vec<_> = chunks
                        .iter()
                        .flat_map(|c| asm.append_chunk(c, 1_000))
                        .collect();
                    assert_eq!(frames.len(), 3, "length {len}, {} chunks", chunks.len());
                    assert_eq!(frames[0], padded[..len]);
                }
            }
        }
    }

    #[test]
    fn an_unpadded_frame_is_not_mistaken_for_padding() {
        // 255 and 254 bytes leave room for pads `01` and `02 02`, but the next frame follows directly.
        for (len, version, packet_type, ttl) in [(255, 1, 1, 7), (255, 1, 2, 0), (254, 2, 2, 0)] {
            let first = frame_of_len(len, false);
            let mut p = sample_packet(b"next");
            (p.version, p.packet_type, p.ttl) = (version, packet_type, ttl);
            p.timestamp = 1_764_000_000_000;
            let next = encode(&p, false).unwrap();
            let mut asm = NotificationStreamAssembler::new();
            let frames = asm.append_chunk(&[&first[..], &next[..]].concat(), 1_000);
            assert_eq!(frames, vec![first, next]);
        }
    }

    #[test]
    fn a_stall_forgets_the_padding_that_was_expected() {
        let mut asm = NotificationStreamAssembler::new();
        assert_eq!(asm.append_chunk(&frame_of_len(255, false), 1_000).len(), 1);
        let next = frame_of_len(60, false);
        assert_eq!(asm.append_chunk(&next, 2_000), vec![next]);
    }
    #[test]
    fn junk_before_a_frame_is_skipped_without_losing_the_frame() {
        let next = frame_of_len(60, false);
        let junk: [&[u8]; 6] = [
            &[0x00],
            &[0xFF],
            &[0x00; 40],
            &[0x05, 0x05, 0x09],
            // A pad cut short by a lost notification.
            &[0x50; 30],
            &[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x7F],
        ];
        for prefix in junk {
            let joined = [prefix, &next[..], &next[..]].concat();
            for size in [1, 7, joined.len()] {
                let mut asm = NotificationStreamAssembler::new();
                let frames: Vec<_> = joined
                    .chunks(size)
                    .flat_map(|c| asm.append_chunk(c, 1_000))
                    .collect();
                assert_eq!(frames, vec![next.clone(), next.clone()], "{prefix:x?}");
                assert_eq!(asm.buffered_len(), 0);
            }
        }
    }

    #[test]
    fn the_rest_of_a_frame_whose_start_was_lost_does_not_swallow_the_next_frame() {
        let next = frame_of_len(300, false);
        for cut in 22..600 {
            // Everything after `cut` arrives; it holds stray 01 and 02 bytes.
            let tail = frame_of_len(700, false).split_off(cut);
            if matches!(tail[0], 1 | 2) {
                continue; // Looks like a header from the first byte on.
            }
            assert!(tail.contains(&1) || tail.contains(&2) || cut > 400);
            let mut asm = NotificationStreamAssembler::new();
            assert!(asm.append_chunk(&tail, 1_000).is_empty());
            assert_eq!(asm.append_chunk(&next, 1_020), vec![next.clone()], "{cut}");
        }
    }

    #[test]
    fn an_invalid_header_still_resets_the_stream() {
        let mut asm = NotificationStreamAssembler::with_limits(64, 250);
        let too_long = frame_of_len(200, false);
        assert!(asm.append_chunk(&too_long[..30], 1_000).is_empty());
        assert_eq!(asm.buffered_len(), 0);
    }
}
