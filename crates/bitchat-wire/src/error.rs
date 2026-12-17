use thiserror::Error;

/// Errors produced while encoding, decoding, or validating BitChat wire frames.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WireError {
    #[error("unsupported packet version: {0}")]
    InvalidVersion(u8),

    #[error("invalid packet header")]
    InvalidHeader,

    #[error("truncated wire frame")]
    TruncatedFrame,

    #[error("unexpected trailing bytes after frame")]
    TrailingBytes,

    #[error("payload length {actual} exceeds limit {limit}")]
    PayloadTooLarge { actual: usize, limit: usize },

    #[error("invalid source route")]
    InvalidRoute,

    #[error("compressed payload is invalid or could not be decompressed")]
    CompressionError,

    #[error(
        "declared decompressed size {declared} from {compressed} compressed bytes exceeds {max_ratio}x limit"
    )]
    DecompressionRatioExceeded {
        declared: usize,
        compressed: usize,
        max_ratio: usize,
    },

    #[error("decompressed size {actual} did not match declared size {declared}")]
    DecompressionSizeMismatch { declared: usize, actual: usize },
}
