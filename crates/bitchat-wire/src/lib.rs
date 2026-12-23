pub mod announcement;
pub mod chat_message;
pub mod compression;
pub mod error;
pub mod file_packet;
pub mod fragment;
pub mod gcs;
pub mod limits;
pub mod message_type;
pub mod noise_payload;
pub mod packet;
pub mod padding;
pub mod peer;
pub mod sync;
pub mod tlv;

#[cfg(kani)]
mod kani_proofs;

pub use announcement::{AnnouncementPacket, AuthenticatedPeerStatePacket};
pub use chat_message::ChatMessagePayload;
pub use error::WireError;
pub use file_packet::FilePacket;
pub use fragment::{
    compute_outbound_fragment_data_size, plan_outbound_fragments, split_frame_into_fragments,
    ActiveFragmentStreamInfo, FragmentKey, FragmentPayload, FragmentReassembler,
    FragmentReassemblerPolicy, ReassemblyStatus, ANDROID_ENTRY_OVERHEAD_BYTES, ANDROID_MAX_STREAMS,
    ANDROID_MAX_TOTAL_BUFFERED_BYTES, DEFAULT_MAX_ASSEMBLY_LIFETIME_MS, FRAGMENT_HEADER_SIZE,
    FRAGMENT_ID_SIZE, FRAGMENT_SIZE_THRESHOLD, MAX_FRAGMENT_COUNT, MAX_FRAGMENT_DATA_SIZE,
};
pub use gcs::{
    bucket as gcs_bucket, bucket_for_hash64 as gcs_bucket_for_hash64,
    build_filter as gcs_build_filter, contains as gcs_contains, contains_id as gcs_contains_id,
    decode_to_sorted_set as gcs_decode_to_sorted_set, derive_p as gcs_derive_p,
    estimate_max_elements as gcs_estimate_max_elements, hash64 as gcs_hash64, GcsFilterParams,
    GCS_MAX_P,
};
pub use limits::{
    file_transfer_limits, max_deflate_ratio, max_frame_bytes, max_payload_bytes, DecodeLimits,
    BROADCAST_RECIPIENT_ID, FLAGS_OFFSET, MAX_DEFLATE_RATIO, MAX_FRAME_OVERHEAD_BYTES,
    MAX_MEDIA_DEFLATE_RATIO, RECIPIENT_ID_SIZE, SENDER_ID_SIZE, SIGNATURE_SIZE, V1_HEADER_SIZE,
    V2_HEADER_SIZE,
};
pub use message_type::MessageType;
pub use noise_payload::{NoisePayload, NoisePayloadType, PrivateMessagePacket};
pub use packet::{
    compute_packet_id, decode, decode_with_limits, encode, expected_frame_length, flags,
    header_size, BitchatPacket, FrameLengthCheck, WirePayloadEncoding,
};
pub use padding::{
    optimal_block_size, pad, pad_in_place, signing_block_size, unpad, unpadded_count,
    SIGNING_BLOCK_SIZES, WIRE_BLOCK_SIZES,
};
pub use peer::{
    public_key_fingerprint, public_key_fingerprint_hex, short_peer_id_bytes, short_peer_id_hex,
    PeerCapabilities,
};
pub use sync::{RequestSyncPacket, SyncTypeFlags};
pub use tlv::UnknownTlv;
