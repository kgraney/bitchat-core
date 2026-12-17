pub mod compression;
pub mod error;
pub mod limits;
pub mod message_type;
pub mod packet;
pub mod padding;

pub use error::WireError;
pub use limits::{
    file_transfer_limits, max_deflate_ratio, max_frame_bytes, max_payload_bytes, DecodeLimits,
    BROADCAST_RECIPIENT_ID, FLAGS_OFFSET, MAX_DEFLATE_RATIO, MAX_FRAME_OVERHEAD_BYTES,
    MAX_MEDIA_DEFLATE_RATIO, RECIPIENT_ID_SIZE, SENDER_ID_SIZE, SIGNATURE_SIZE, V1_HEADER_SIZE,
    V2_HEADER_SIZE,
};
pub use message_type::MessageType;
pub use packet::{
    compute_packet_id, decode, decode_with_limits, encode, expected_frame_length, flags,
    header_size, BitchatPacket, FrameLengthCheck, WirePayloadEncoding,
};
pub use padding::{
    optimal_block_size, pad, pad_in_place, signing_block_size, unpad, unpadded_count,
    SIGNING_BLOCK_SIZES, WIRE_BLOCK_SIZES,
};
