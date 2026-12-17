use thiserror::Error;

/// Errors produced while encoding, decoding, or validating BitChat wire frames and inner payloads.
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

    #[error("malformed TLV stream")]
    MalformedTlv,

    #[error("duplicate TLV tag: 0x{0:02x}")]
    DuplicateTlv(u8),

    #[error("missing required field: {0}")]
    MissingRequiredField(&'static str),

    #[error("unknown type byte: 0x{0:02x}")]
    UnknownType(u8),

    #[error("invalid fragment metadata or bounds")]
    InvalidFragment,

    #[error("invalid payload: {0}")]
    InvalidPayload(&'static str),
}
