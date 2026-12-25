pub mod announce_v2;
pub mod announcement;
pub mod board;
pub mod cashu;
pub mod chat_message;
pub mod compression;
pub mod courier;
pub mod error;
pub mod file_packet;
pub mod fragment;
pub mod gcs;
pub mod groups;
pub mod interactions;
pub mod limits;
pub mod lora;
pub mod media_validation;
pub mod mesh_ping;
pub mod message_type;
pub mod noise_payload;
pub mod nostr_carrier;
pub mod packet;
pub mod padding;
pub mod peer;
pub mod prekey_bundle;
pub mod stream_assembler;
pub mod sync;
pub mod tlv;
pub mod triband;
pub mod voice_burst;
pub mod vouch;

#[cfg(kani)]
mod kani_proofs;

pub use announce_v2::{
    AnnounceV2Packet, ANNOUNCE_V2_MAX_BRIDGE_GEOHASH_LEN, ANNOUNCE_V2_TAG_BLOCK_SIZE,
    PEER_ROTATION_ID_SIZE, PEER_ROTATION_TAG_SLOTS,
};
pub use announcement::{AnnouncementPacket, AuthenticatedPeerStatePacket};
pub use board::{
    board_wire_urgent_flag, is_valid_board_geohash, BoardPostPacket, BoardTombstonePacket,
    BoardWire, PostExpiry, BOARD_CONTENT_MAX_BYTES, BOARD_GEOHASH_MAX_LEN, BOARD_MAX_LIFETIME_MS,
    BOARD_NICKNAME_MAX_BYTES, BOARD_POST_ID_LEN, BOARD_POST_SIGNING_CONTEXT, BOARD_SIGNATURE_LEN,
    BOARD_SIGNING_KEY_LEN, BOARD_TOMBSTONE_SIGNING_CONTEXT, BOARD_URGENT_FLAG,
};
pub use cashu::{
    canonical_mint_url, cashu_bare_token, cashu_bare_token_with_max_len, cashu_decode_full_tokens,
    cashu_decode_token, cashu_decode_token_with_max_len, cashu_derive_nut02_v1_keyset_id,
    cashu_derive_nut02_v2_keyset_id, cashu_encode_v3_token, cashu_encode_v4_respecting_limit,
    cashu_encode_v4_token, cashu_extract_tokens, cashu_verify_keyset_id_commitment,
    cashu_wallet_uri, cashu_web_redeem_uri, CashuBlindSignature, CashuBlindedMessage, CashuDleq,
    CashuProof, CashuToken, CashuTokenInfo, CASHU_MAX_AMOUNT, CASHU_MAX_CBOR_CONTAINER_LEN,
    CASHU_MAX_CBOR_ITEMS, CASHU_MAX_INPUT_FEE_PPK, CASHU_MAX_NESTING_DEPTH, CASHU_MAX_TOKEN_LENGTH,
    CASHU_WALLET_MAX_CBOR_CONTAINER_LEN, CASHU_WALLET_MAX_CBOR_DEPTH, CASHU_WALLET_MAX_CBOR_ITEMS,
    CASHU_WALLET_MAX_PROOFS_PER_TOKEN,
};
pub use chat_message::ChatMessagePayload;
pub use courier::{
    CourierEnvelope, COURIER_MAX_CIPHERTEXT_BYTES, COURIER_MAX_COPIES, COURIER_MAX_LIFETIME_MS,
    COURIER_TAG_SIZE,
};
pub use error::WireError;
pub use file_packet::FilePacket;
pub use fragment::{
    compute_outbound_fragment_data_size, compute_outbound_fragment_data_size_with_mtu,
    plan_outbound_fragments, plan_outbound_fragments_with_options, split_frame_into_fragments,
    ActiveFragmentStreamInfo, CompletedFragmentPacket, FragmentKey, FragmentPayload,
    FragmentReassembler, FragmentReassemblerPolicy, OutboundFragmentPlan, ReassemblyStatus,
    ANDROID_ENTRY_OVERHEAD_BYTES, ANDROID_MAX_STREAMS, ANDROID_MAX_TOTAL_BUFFERED_BYTES,
    DEFAULT_MAX_ASSEMBLY_LIFETIME_MS, FRAGMENT_HEADER_SIZE, FRAGMENT_IDLE_EVICTION_MS,
    FRAGMENT_ID_SIZE, FRAGMENT_RESYNC_RETRY_MS, FRAGMENT_RESYNC_STALL_MS,
    FRAGMENT_SCAN_PAUSE_THRESHOLD, FRAGMENT_SIZE_THRESHOLD, FRAGMENT_SPACING_BROADCAST_MS,
    FRAGMENT_SPACING_DIRECTED_MS, MAX_FRAGMENT_COUNT, MAX_FRAGMENT_DATA_SIZE,
    MAX_FRAGMENT_ID_FILTER_COUNT, MIN_FRAGMENT_DATA_SIZE,
};
pub use gcs::{
    bucket as gcs_bucket, bucket_for_hash64 as gcs_bucket_for_hash64,
    build_filter as gcs_build_filter, contains as gcs_contains, contains_id as gcs_contains_id,
    decode_to_sorted_set as gcs_decode_to_sorted_set, derive_p as gcs_derive_p,
    estimate_max_elements as gcs_estimate_max_elements, hash64 as gcs_hash64, GcsFilterParams,
    GCS_MAX_P,
};
pub use groups::{
    crew_relative_vector, crew_telemetry_signing_content, decode_fixed_hex_32, decode_group_admins,
    decode_group_roster, decode_group_routing, encode_group_admins, encode_group_roster,
    encode_group_routing, encode_group_tlv, group_admin_digest, group_id_from_peer_id,
    group_key_sync_signing_content, group_message_legacy_signing_content_v1,
    group_message_signing_content_v2, group_nostr_binding_content, group_peer_id,
    group_state_carries_admin_fields, group_state_legacy_signing_content,
    group_state_signing_content_v3, is_group_peer_id, is_lowercase_hex_64,
    is_valid_group_message_id, is_valid_group_name, parse_group_tlv, BitchatGroup, CrewCardinal,
    CrewCheckInPayload, CrewCheckInStatus, CrewLocationBeacon, CrewRelativeVector, CrewTelemetry,
    GroupKeySyncRequest, GroupMember, GroupMessageEnvelope, GroupStatePayload, GroupTlvField,
    CREW_CHECKIN_WIRE_SIZE, CREW_LOCATION_DEFAULT_TTL_SECONDS, CREW_LOCATION_MIN_TTL_SECONDS,
    CREW_LOCATION_WIRE_SIZE, CREW_TELEMETRY_SIGNING_DOMAIN, GROUP_ID_LENGTH, GROUP_KEYSYNC_MAGIC,
    GROUP_KEYSYNC_SIGNING_DOMAIN, GROUP_KEY_LENGTH, GROUP_MAX_EPOCH, GROUP_MAX_EPOCH_STEP,
    GROUP_MAX_GROUPS, GROUP_MAX_MEMBERS, GROUP_MAX_MESSAGE_ID_BYTES, GROUP_MAX_NAME_LENGTH,
    GROUP_MAX_NAME_UTF8_BYTES, GROUP_MAX_UNSOLICITED, GROUP_MAX_UNSOLICITED_PER_CREATOR,
    GROUP_MSG_SIGNING_DOMAIN_V1, GROUP_MSG_SIGNING_DOMAIN_V2, GROUP_NOSTR_BINDING_DOMAIN,
    GROUP_ROSTER_MAX_NICKNAME_BYTES, GROUP_STATE_SIGNING_DOMAIN_V1, GROUP_STATE_SIGNING_DOMAIN_V2,
    GROUP_STATE_SIGNING_DOMAIN_V3,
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
pub use lora::{
    kiss_encode, lora_crc16_ccitt, lora_decode_reassembled_body, lora_encode_packet,
    lora_encode_raw_payload, lora_stable_bytes_id, lora_stable_packet_id,
    meshtastic_decode_from_radio, meshtastic_decode_from_radio_message, meshtastic_encode_to_radio,
    meshtastic_encode_want_config, KissStreamDecoder, LoRaChunkFrame, LoRaRadioProtocol,
    LoRaReassemblyBuffer, LoRaRegionPreset, MeshtasticFromRadioMessage, KISS_CMD_DATA_FRAME,
    KISS_FEND, KISS_FESC, KISS_MAX_FRAME_BYTES, KISS_TFEND, KISS_TFESC, LORA_CHUNK_COMPRESSED_FLAG,
    LORA_CHUNK_HEADER_BYTES, LORA_CHUNK_MAGIC, LORA_CHUNK_MAX_CHUNKS,
    LORA_CHUNK_MAX_ENCODED_PACKET_BYTES, LORA_CHUNK_PROTOCOL_VERSION,
    LORA_REASSEMBLY_MAX_ASSEMBLIES, LORA_REASSEMBLY_TIMEOUT_MS, MESHTASTIC_BLE_FROM_NUM_UUID,
    MESHTASTIC_BLE_FROM_RADIO_UUID, MESHTASTIC_BLE_SERVICE_UUID, MESHTASTIC_BLE_TO_RADIO_UUID,
    MESHTASTIC_BROADCAST_NODE_ADDRESS, MESHTASTIC_MAX_PAYLOAD_BYTES,
    MESHTASTIC_PRIVATE_APP_PORTNUM, NORDIC_UART_RX_UUID, NORDIC_UART_SERVICE_UUID,
    NORDIC_UART_TX_UUID,
};
pub use media_validation::{
    format_utc_media_timestamp, is_safe_media_filename, matches_adts_aac, matches_isobmff,
    outgoing_image_filename, outgoing_voice_filename, sanitize_incoming_filename,
    utc_datetime_components, validate_incoming_file_packet, AllowedMimeType, IncomingFileRejection,
    MediaCategory, MAX_MEDIA_FILENAME_BYTES,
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
    PeerCapabilities, PeerIdPrefix, UnifiedPeerId,
};
pub use prekey_bundle::{
    PrekeyBundle, PrekeyEntry, PREKEY_KEY_SIZE, PREKEY_MAX_COUNT, PREKEY_SIGNATURE_SIZE,
};
pub use stream_assembler::{
    ambiguous_padding_len, inspect_short_padding, inspect_stream_prefix,
    resync_header_is_plausible, NotificationStreamAssembler, ShortPaddingDecision,
    StreamPrefixDecision, STREAM_ASSEMBLER_COMPACT_MIN_OFFSET, STREAM_ASSEMBLER_MAX_BUFFER_BYTES,
    STREAM_ASSEMBLER_MIN_PREFIX_BYTES, STREAM_ASSEMBLER_STALL_RESET_MS,
};
pub use sync::{RequestSyncPacket, SyncTypeFlags};
pub use tlv::UnknownTlv;
pub use triband::{
    UwbHandshakePayload, UwbRangingPurpose, WiFiBulkAcceptPayload, WiFiBulkDeclineReason,
    WiFiBulkOfferPayload, WiFiBulkTransportKind, UWB_HANDSHAKE_VERSION,
    UWB_MAX_DISCOVERY_TOKEN_BYTES, UWB_MAX_GROUP_ID_BYTES, UWB_NONCE_BYTES,
    WIFI_BULK_MAX_FILENAME_HINT_BYTES, WIFI_BULK_MAX_PAYLOAD_BYTES,
    WIFI_BULK_MAX_SERVICE_TOKEN_BYTES, WIFI_BULK_MAX_TRANSFER_ID_BYTES, WIFI_BULK_SHA256_BYTES,
    WIFI_BULK_TRANSFER_KEY_BYTES, WIFI_BULK_VERSION,
};
pub use voice_burst::{
    adts_frame_aac_16k_mono, VoiceBurstCodec, VoiceBurstKind, VoiceBurstPacket,
    VoiceBurstPacketizer, VOICE_BURST_GROUP_ID_SIZE, VOICE_BURST_HEADER_SIZE, VOICE_BURST_ID_SIZE,
    VOICE_BURST_MAX_ADTS_PAYLOAD_BYTES, VOICE_BURST_MAX_CONTENT_BYTES,
    VOICE_BURST_MAX_FRAMES_PER_PACKET,
};
pub use vouch::{
    vouch_is_expired, vouch_signing_preimage, VouchAttestation, VOUCH_BATCH_INTERVAL_MS,
    VOUCH_ENCODED_SIZE, VOUCH_FINGERPRINT_SIZE, VOUCH_MAX_AGE_MS, VOUCH_MAX_BATCH_COUNT,
    VOUCH_MAX_CLOCK_SKEW_MS, VOUCH_MAX_VOUCHERS_PER_VOUCHEE, VOUCH_SIGNATURE_SIZE,
    VOUCH_SIGNING_CONTEXT, VOUCH_SIGNING_KEY_SIZE, VOUCH_SIGNING_PREIMAGE_SIZE,
};

/// Compact, zero-allocation, worst-case $O(n \log n)$ in-place unstable heapsort.
///
/// Used on total-order comparators across the workspace so release builds avoid
/// per-type `core::slice::sort` (`driftsort`/`ipnsort`) monomorphization bloat
/// under the mobile 5 MiB binary budget.
pub fn compact_sort_unstable_by<T, F>(slice: &mut [T], mut cmp: F)
where
    F: FnMut(&T, &T) -> core::cmp::Ordering,
{
    let len = slice.len();
    if len < 2 {
        return;
    }
    fn sift_down<T, F: FnMut(&T, &T) -> core::cmp::Ordering>(
        s: &mut [T],
        mut root: usize,
        end: usize,
        cmp: &mut F,
    ) {
        while let Some(left) = root.checked_mul(2).and_then(|v| v.checked_add(1)) {
            if left >= end {
                break;
            }
            let right = left + 1;
            let child = if right < end && cmp(&s[left], &s[right]) == core::cmp::Ordering::Less {
                right
            } else {
                left
            };
            if cmp(&s[root], &s[child]) == core::cmp::Ordering::Less {
                s.swap(root, child);
                root = child;
            } else {
                break;
            }
        }
    }
    for start in (0..len / 2).rev() {
        sift_down(slice, start, len, &mut cmp);
    }
    for end in (1..len).rev() {
        slice.swap(0, end);
        sift_down(slice, 0, end, &mut cmp);
    }
}

#[cfg(test)]
mod compact_sort_tests {
    use super::compact_sort_unstable_by;

    #[test]
    fn compact_sort_matches_std_sort() {
        for n in 0..=40 {
            let mut a: Vec<u32> = (0..n).map(|i| (i * 37 + 13) % 19).collect();
            let mut b = a.clone();
            compact_sort_unstable_by(&mut a, u32::cmp);
            b.sort_unstable();
            assert_eq!(a, b);
        }
    }
}
