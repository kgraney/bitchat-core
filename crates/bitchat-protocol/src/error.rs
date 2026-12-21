use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("invalid peer ID length (expected 8 bytes)")]
    InvalidPeerId,

    #[error("wire encoding error: {0}")]
    Wire(#[from] bitchat_wire::WireError),

    #[error("message content exceeds all transport limits")]
    ContentTooLarge,
}
