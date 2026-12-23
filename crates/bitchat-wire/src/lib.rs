pub mod announce_v2;
pub mod announcement;
pub mod chat_message;
pub mod compression;
pub mod courier;
pub mod error;
pub mod file_packet;
pub mod fragment;
pub mod gcs;
pub mod interactions;
pub mod limits;
pub mod mesh_ping;
pub mod message_type;
pub mod noise_payload;
pub mod nostr_carrier;
pub mod packet;
pub mod padding;
pub mod peer;
pub mod prekey_bundle;
pub mod sync;
pub mod tlv;
pub mod voice_burst;

#[cfg(kani)]
mod kani_proofs;

pub use announce_v2::{
    AnnounceV2Packet, ANNOUNCE_V2_MAX_BRIDGE_GEOHASH_LEN, ANNOUNCE_V2_TAG_BLOCK_SIZE,
    PEER_ROTATION_ID_SIZE, PEER_ROTATION_TAG_SLOTS,
};
pub use announcement::{AnnouncementPacket, AuthenticatedPeerStatePacket};
pub use chat_message::ChatMessagePayload;
pub use courier::{
    CourierEnvelope, COURIER_MAX_CIPHERTEXT_BYTES, COURIER_MAX_COPIES, COURIER_MAX_LIFETIME_MS,
    COURIER_TAG_SIZE,
};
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
pub use interactions::{
    decode_remote_media_key, encode_reaction, encode_reply, encode_reply_bounded,
    is_stable_private_media_id, is_swift_whitespace, is_swift_whitespace_or_newline,
    mesh_message_stable_id, parse_reaction, parse_reply, private_media_stable_id, reply_body_of,
    reply_matches_snippet, reply_single_line, reply_snippet, swift_trim_whitespace_and_newlines,
    swift_trim_whitespaces, ParsedReaction, ParsedReply, RemoteMediaDescriptor, RemoteMediaKind,
    REACTION_MAX_EMOJI_GRAPHEMES, REACTION_MAX_TARGET_GRAPHEMES, REACTION_SENT_TARGET_LEN,
    REMOTE_MEDIA_KEY_BYTES, REMOTE_MEDIA_MARKER_PREFIX, REMOTE_MEDIA_MARKER_SUFFIX,
    REMOTE_MEDIA_MAX_PLAINTEXT_BYTES, REMOTE_MEDIA_MAX_URL_LENGTH, REMOTE_MEDIA_VERSION,
    REPLY_MAX_SNIPPET_GRAPHEMES,
};
pub use limits::{
    file_transfer_limits, max_deflate_ratio, max_frame_bytes, max_payload_bytes, DecodeLimits,
    BROADCAST_RECIPIENT_ID, FLAGS_OFFSET, MAX_DEFLATE_RATIO, MAX_FRAME_OVERHEAD_BYTES,
    MAX_MEDIA_DEFLATE_RATIO, RECIPIENT_ID_SIZE, SENDER_ID_SIZE, SIGNATURE_SIZE, V1_HEADER_SIZE,
    V2_HEADER_SIZE,
};
pub use mesh_ping::{MeshPingPayload, MESH_PING_ENCODED_SIZE, MESH_PING_NONCE_SIZE};
pub use message_type::MessageType;
pub use noise_payload::{NoisePayload, NoisePayloadType, PrivateMessagePacket};
pub use nostr_carrier::{
    NostrCarrierDirection, NostrCarrierPacket, NOSTR_CARRIER_BRIDGE_CELL_PRECISION,
    NOSTR_CARRIER_MAX_EVENT_JSON_BYTES, NOSTR_CARRIER_MAX_GEOHASH_LENGTH,
};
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
pub use prekey_bundle::{
    PrekeyBundle, PrekeyEntry, PREKEY_KEY_SIZE, PREKEY_MAX_COUNT, PREKEY_SIGNATURE_SIZE,
};
pub use sync::{RequestSyncPacket, SyncTypeFlags};
pub use tlv::UnknownTlv;
pub use voice_burst::{
    adts_frame_aac_16k_mono, VoiceBurstCodec, VoiceBurstKind, VoiceBurstPacket,
    VoiceBurstPacketizer, VOICE_BURST_GROUP_ID_SIZE, VOICE_BURST_HEADER_SIZE, VOICE_BURST_ID_SIZE,
    VOICE_BURST_MAX_ADTS_PAYLOAD_BYTES, VOICE_BURST_MAX_CONTENT_BYTES,
    VOICE_BURST_MAX_FRAMES_PER_PACKET,
};
