use std::io::Write;

use flate2::{Compression, Decompress, FlushDecompress, Status};

use crate::error::WireError;

/// Payloads shorter than this threshold are never compressed.
pub const COMPRESSION_THRESHOLD: usize = 100;

/// Decide whether a payload is a good candidate for raw-DEFLATE compression.
///
/// Uses a zero-allocation 256-bit unique-byte bitset:
/// - `< 100` bytes: never compress
/// - `>= 512` bytes: scan full payload; compress if distinct bytes `< 231` (< 90% of 256)
/// - `100..512` bytes: probe up to 256 bytes against ~3σ below uniform random entropy
pub fn should_compress(data: &[u8]) -> bool {
    let count = data.len();
    if count < COMPRESSION_THRESHOLD {
        return false;
    }
    if count >= 512 {
        unique_byte_count(data, 231) < 231
    } else {
        let sample_size = count.min(256);
        let max_unique = (sample_size * (420 - (sample_size >> 1))) >> 9;
        unique_byte_count(&data[..sample_size], max_unique) < max_unique
    }
}

fn unique_byte_count(src: &[u8], stop_at: usize) -> usize {
    let mut b = [0u64; 4];
    for chunk in src.chunks(256) {
        for &v in chunk {
            let bucket = (v >> 6) as usize;
            let bit = 1u64 << (v & 63);
            b[bucket] |= bit;
        }
        let unique = (b[0].count_ones()
            + b[1].count_ones()
            + b[2].count_ones()
            + b[3].count_ones()) as usize;
        if unique >= stop_at {
            return unique;
        }
    }
    (b[0].count_ones() + b[1].count_ones() + b[2].count_ones() + b[3].count_ones()) as usize
}

/// Compress `data` using raw DEFLATE (RFC 1951, no zlib header/trailer).
///
/// Returns `None` if `data.len() < COMPRESSION_THRESHOLD` or if compression does
/// not strictly shrink the payload.
pub fn compress(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < COMPRESSION_THRESHOLD {
        return None;
    }
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::with_capacity(data.len()), Compression::default());
    encoder.write_all(data).ok()?;
    let compressed = encoder.finish().ok()?;
    if !compressed.is_empty() && compressed.len() < data.len() {
        Some(compressed)
    } else {
        None
    }
}

/// Inflate a compressed wire payload into *exactly* `original_size` bytes.
///
/// - Enforces strict completion (`StreamEnd`), exact output length, and zero trailing
///   input bytes after the stream ends.
/// - Never allocates more than `original_size` bytes.
/// - Supports raw DEFLATE (canonical) and falls back cleanly for legacy RFC 1950
///   zlib-wrapped streams when the prefix matches a valid zlib header.
pub fn decompress_exact(compressed: &[u8], original_size: usize) -> Result<Vec<u8>, WireError> {
    if compressed.is_empty() || original_size == 0 {
        return Err(WireError::CompressionError);
    }

    if looks_like_zlib(compressed) {
        if let Ok(out) = inflate_exact(compressed, original_size, true) {
            return Ok(out);
        }
    }
    inflate_exact(compressed, original_size, false)
}

fn looks_like_zlib(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    let cmf = data[0] as u16;
    let flg = data[1] as u16;
    (cmf & 0x0F) == 8 && (cmf >> 4) <= 7 && ((cmf << 8) | flg) % 31 == 0
}

fn inflate_exact(
    compressed: &[u8],
    original_size: usize,
    zlib_header: bool,
) -> Result<Vec<u8>, WireError> {
    let mut decomp = Decompress::new(zlib_header);
    let mut out = vec![0u8; original_size];

    loop {
        let in_pos = decomp.total_in() as usize;
        let out_pos = decomp.total_out() as usize;

        if out_pos == original_size {
            // Output buffer is full. Probe with a 1-byte scratch buffer to distinguish
            // "stream ended right at original_size" from "stream has more data".
            let mut probe = [0u8; 1];
            let status = decomp
                .decompress(&compressed[in_pos..], &mut probe, FlushDecompress::Finish)
                .map_err(|_| WireError::CompressionError)?;
            let final_out = decomp.total_out() as usize;
            let final_in = decomp.total_in() as usize;
            return match status {
                Status::StreamEnd if final_out == original_size && final_in == compressed.len() => {
                    Ok(out)
                }
                Status::StreamEnd if final_out != original_size => {
                    Err(WireError::DecompressionSizeMismatch {
                        declared: original_size,
                        actual: final_out,
                    })
                }
                _ => Err(WireError::CompressionError),
            };
        }

        let before_in = in_pos;
        let before_out = out_pos;
        let status = decomp
            .decompress(
                &compressed[in_pos..],
                &mut out[out_pos..],
                FlushDecompress::Finish,
            )
            .map_err(|_| WireError::CompressionError)?;

        let after_in = decomp.total_in() as usize;
        let after_out = decomp.total_out() as usize;

        match status {
            Status::StreamEnd => {
                if after_out != original_size {
                    return Err(WireError::DecompressionSizeMismatch {
                        declared: original_size,
                        actual: after_out,
                    });
                }
                if after_in != compressed.len() {
                    return Err(WireError::TrailingBytes);
                }
                return Ok(out);
            }
            Status::Ok | Status::BufError => {
                if after_in == before_in && after_out == before_out {
                    // No progress possible (truncated stream or output full without end).
                    return Err(WireError::CompressionError);
                }
            }
        }
    }
}
