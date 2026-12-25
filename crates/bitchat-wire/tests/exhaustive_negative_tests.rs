use std::io::Write;

use bitchat_wire::{
    compression, decode, encode, expected_frame_length, gcs_build_filter, gcs_contains_id,
    gcs_decode_to_sorted_set, pad, split_frame_into_fragments, unpad, AnnouncementPacket,
    AuthenticatedPeerStatePacket, BitchatPacket, ChatMessagePayload, DecodeLimits, FilePacket,
    FragmentPayload, FragmentReassembler, FrameLengthCheck, MessageType, NoisePayload,
    PeerCapabilities, PrivateMessagePacket, RequestSyncPacket, SyncTypeFlags, WireError,
};
use flate2::write::ZlibEncoder;
use flate2::Compression;

/// Deterministic xorshift64* PRNG for reproducible fuzz/corruption tests without external deps.
struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next_u64() & 0xFF) as u8).collect()
    }
}

#[test]
fn every_prefix_truncation_rejected_across_all_codecs() {
    // 1. Outer v1 and v2 routed signed packets
    let v2 = BitchatPacket {
        version: 2,
        packet_type: MessageType::NoiseEncrypted.as_u8(),
        sender_id: vec![0x11; 8],
        recipient_id: Some(vec![0x22; 8]),
        timestamp: 1_764_460_800_000,
        payload: b"payload bytes".to_vec(),
        signature: Some(vec![0xab; 64]),
        ttl: 5,
        route: Some(vec![vec![0x33; 8], vec![0x44; 8]]),
        is_rsr: true,
        wire_payload: None,
    };
    let v2_bytes = encode(&v2, false).unwrap();
    for cut in 0..v2_bytes.len() {
        assert!(
            decode(&v2_bytes[..cut]).is_err(),
            "v2 packet accepted truncated prefix {cut}/{}",
            v2_bytes.len()
        );
    }

    // 2. ChatMessagePayload (required fields)
    let chat = ChatMessagePayload {
        id: "id-1".into(),
        sender: "alice".into(),
        content: "hello mesh".into(),
        timestamp_millis: 123456,
        is_relay: false,
        is_private: false,
        original_sender: None,
        recipient_nickname: None,
        sender_peer_id: None,
        mentions: None,
        channel: None,
        is_encrypted: false,
        encrypted_content: None,
    };
    let chat_bytes = chat.encode();
    for cut in 0..chat_bytes.len() {
        assert!(
            ChatMessagePayload::decode(&chat_bytes[..cut]).is_err(),
            "ChatMessagePayload accepted truncated prefix {cut}/{}",
            chat_bytes.len()
        );
    }

    // 3. AnnouncementPacket (required TLVs only)
    let ann = AnnouncementPacket {
        nickname: "alice".into(),
        noise_public_key: vec![0xaa; 32],
        signing_public_key: vec![0xbb; 32],
        direct_neighbors: None,
        capabilities: None,
        bridge_geohash: None,
        unknown_tlvs: Vec::new(),
    };
    let ann_bytes = ann.encode().unwrap();
    for cut in 0..ann_bytes.len() {
        assert!(
            AnnouncementPacket::decode(&ann_bytes[..cut]).is_err(),
            "AnnouncementPacket accepted truncated prefix {cut}/{}",
            ann_bytes.len()
        );
    }

    // 4. AuthenticatedPeerStatePacket
    let aps = AuthenticatedPeerStatePacket {
        capabilities: PeerCapabilities::PRIVATE_MEDIA.union(PeerCapabilities::BRIDGE),
        signing_public_key: vec![0x55; 32],
    };
    let aps_bytes = aps.encode().unwrap();
    for cut in 0..aps_bytes.len() {
        assert!(
            AuthenticatedPeerStatePacket::decode(&aps_bytes[..cut]).is_err(),
            "AuthenticatedPeerStatePacket accepted truncated prefix {cut}/{}",
            aps_bytes.len()
        );
    }

    // 5. PrivateMessagePacket (standard and extended)
    for (allow_ext, content) in [(false, "hello".to_string()), (true, "x".repeat(300))] {
        let pm = PrivateMessagePacket {
            message_id: "msg-1".into(),
            content,
        };
        let pm_bytes = pm.encode(allow_ext).unwrap();
        for cut in 0..pm_bytes.len() {
            assert!(
                PrivateMessagePacket::decode(&pm_bytes[..cut]).is_err(),
                "PrivateMessagePacket(ext={allow_ext}) accepted truncated prefix {cut}/{}",
                pm_bytes.len()
            );
        }
    }

    // 6. FilePacket
    let fp = FilePacket {
        file_name: Some("pic.jpg".into()),
        file_size: Some(16),
        mime_type: Some("image/jpeg".into()),
        content: vec![0xde; 16],
    };
    let fp_bytes = fp.encode().unwrap();
    for cut in 0..fp_bytes.len() {
        assert!(
            FilePacket::decode(&fp_bytes[..cut]).is_err(),
            "FilePacket accepted truncated prefix {cut}/{}",
            fp_bytes.len()
        );
    }

    // 7. RequestSyncPacket (required TLVs)
    let req = RequestSyncPacket {
        p: 19,
        m: 1024,
        data: vec![0xaa, 0xbb, 0xcc],
        types: None,
        since_timestamp: None,
        fragment_id_filter: None,
    };
    let req_bytes = req.encode().unwrap();
    for cut in 0..req_bytes.len() {
        assert!(
            RequestSyncPacket::decode(&req_bytes[..cut]).is_err(),
            "RequestSyncPacket accepted truncated prefix {cut}/{}",
            req_bytes.len()
        );
    }

    // 8. FragmentPayload header
    for cut in 0..bitchat_wire::FRAGMENT_HEADER_SIZE {
        assert!(FragmentPayload::decode(&vec![0u8; cut]).is_err());
    }
}

#[test]
fn deterministic_fuzz_and_bitflip_never_panics() {
    let mut rng = Rng(0xB17C_4A70_CAFE_BABE);

    for _ in 0..2_000 {
        let len = (rng.next_u64() % 512) as usize;
        let buf = rng.next_bytes(len);

        let _ = decode(&buf);
        let _ = expected_frame_length(&buf);
        let _ = AnnouncementPacket::decode(&buf);
        let _ = AuthenticatedPeerStatePacket::decode(&buf);
        let _ = PrivateMessagePacket::decode(&buf);
        let _ = NoisePayload::decode(&buf);
        let _ = ChatMessagePayload::decode(&buf);
        let _ = FilePacket::decode(&buf);
        let _ = FragmentPayload::decode(&buf);
        let _ = RequestSyncPacket::decode(&buf);
        let _ = unpad(&buf);
        let p = (rng.next_u64() % 40) as u8;
        let m = rng.next_u64() as u32;
        let _ = gcs_decode_to_sorted_set(p, m, &buf);
    }
}

#[test]
fn compression_strict_eof_trailing_bytes_and_zlib_fallback() {
    let payload = b"repeated mesh payload for compression test!! ".repeat(20);
    assert!(compression::should_compress(&payload));

    let raw_deflate = compression::compress(&payload).expect("compresses");
    assert_eq!(
        compression::decompress_exact(&raw_deflate, payload.len()).unwrap(),
        payload
    );

    // Under-declared original size must be rejected (prevents truncation spoofing).
    assert!(compression::decompress_exact(&raw_deflate, payload.len() - 1).is_err());

    // Over-declared original size must be rejected.
    assert!(compression::decompress_exact(&raw_deflate, payload.len() + 1).is_err());

    // Trailing garbage byte after valid raw-DEFLATE stream must be rejected.
    let mut with_trailing = raw_deflate.clone();
    with_trailing.push(0x00);
    assert!(compression::decompress_exact(&with_trailing, payload.len()).is_err());

    // Legacy RFC 1950 zlib-wrapped stream is accepted via fallback.
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(&payload).unwrap();
    let zlib_bytes = zenc.finish().unwrap();
    assert_eq!(
        compression::decompress_exact(&zlib_bytes, payload.len()).unwrap(),
        payload
    );

    // High-entropy random payload skips compression.
    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    let random_200 = rng.next_bytes(200);
    assert!(!compression::should_compress(&random_200));
    let random_1024 = rng.next_bytes(1024);
    assert!(!compression::should_compress(&random_1024));
}

#[test]
fn authenticated_peer_state_rejects_duplicates_bad_version_and_non_canonical_caps() {
    let good_key = vec![0x42; 32];

    // Wrong version (0x02)
    let mut bad_ver = AuthenticatedPeerStatePacket {
        capabilities: PeerCapabilities::PRIVATE_MEDIA,
        signing_public_key: good_key.clone(),
    }
    .encode()
    .unwrap();
    bad_ver[0] = 0x02;
    assert_eq!(
        AuthenticatedPeerStatePacket::decode(&bad_ver),
        Err(WireError::InvalidVersion(0x02))
    );

    // Non-canonical capabilities (trailing 0x00 byte: [0x01, 0x00] instead of [0x01])
    let mut non_canon = vec![0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x20];
    non_canon.extend_from_slice(&good_key);
    assert!(AuthenticatedPeerStatePacket::decode(&non_canon).is_err());

    // Duplicate capabilities TLV
    let mut dup_caps = vec![0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x02, 0x20];
    dup_caps.extend_from_slice(&good_key);
    assert_eq!(
        AuthenticatedPeerStatePacket::decode(&dup_caps),
        Err(WireError::DuplicateTlv(0x01))
    );

    // Unknown TLV is skipped cleanly
    let mut with_unknown = vec![0x01, 0x7f, 0x02, 0xca, 0xfe, 0x01, 0x01, 0x00, 0x02, 0x20];
    with_unknown.extend_from_slice(&good_key);
    let decoded = AuthenticatedPeerStatePacket::decode(&with_unknown).unwrap();
    assert_eq!(decoded.capabilities, PeerCapabilities::EMPTY);
    assert_eq!(decoded.signing_public_key, good_key);
}

#[test]
fn private_message_bounds_extended_tlv_and_duplicates() {
    // 255-byte content fits standard 0x01
    let pm255 = PrivateMessagePacket {
        message_id: "m1".into(),
        content: "a".repeat(255),
    };
    let wire255 = pm255.encode(false).unwrap();
    assert_eq!(PrivateMessagePacket::decode(&wire255).unwrap(), pm255);

    // 256-byte content rejected without allow_extended_content, accepted with it (0x02)
    let pm256 = PrivateMessagePacket {
        message_id: "m1".into(),
        content: "a".repeat(256),
    };
    assert!(pm256.encode(false).is_err());
    let wire256 = pm256.encode(true).unwrap();
    assert_eq!(PrivateMessagePacket::decode(&wire256).unwrap(), pm256);

    // 16_001-byte content rejected even with extended
    let pm_huge = PrivateMessagePacket {
        message_id: "m1".into(),
        content: "a".repeat(16_001),
    };
    assert!(pm_huge.encode(true).is_err());

    // Duplicate content TLV (0x01 then 0x02) rejected
    let dup = hex::decode("00026d3101016102000162").unwrap();
    assert!(matches!(
        PrivateMessagePacket::decode(&dup),
        Err(WireError::DuplicateTlv(_))
    ));
}

#[test]
fn file_packet_legacy_encodings_and_1mib_limit() {
    // Legacy 8-byte fileSize + legacy 2-byte content length
    let legacy = hex::decode(
        "01000474657374\
         0200080000000000000003\
         03000a746578742f706c61696e\
         040003616263",
    )
    .unwrap();
    let decoded = FilePacket::decode(&legacy).unwrap();
    assert_eq!(decoded.file_name.as_deref(), Some("test"));
    assert_eq!(decoded.file_size, Some(3));
    assert_eq!(decoded.mime_type.as_deref(), Some("text/plain"));
    assert_eq!(decoded.content, b"abc");

    // 1 MiB + 1 rejected on encode
    let oversized = FilePacket {
        file_name: Some("big.bin".into()),
        file_size: None,
        mime_type: None,
        content: vec![0u8; 1024 * 1024 + 1],
    };
    assert!(!oversized.can_encode());
    assert!(oversized.encode().is_err());
}

#[test]
fn fragment_reassembler_enforces_security_bounds_and_ttl() {
    let mut reassembler = FragmentReassembler::new(DecodeLimits::canonical(), 2, 10_000);

    // 1. Reject nested fragmentation (original_type == Fragment)
    let nested = FragmentPayload {
        fragment_id: [1; 8],
        index: 0,
        total: 2,
        original_type: MessageType::Fragment.as_u8(),
        data: vec![0xaa; 10],
    };
    assert_eq!(
        reassembler.insert(nested, 1000),
        Err(WireError::InvalidFragment)
    );

    // 2. Reject mismatched total or original_type on same fragment_id
    let f0 = FragmentPayload {
        fragment_id: [2; 8],
        index: 0,
        total: 2,
        original_type: MessageType::Announce.as_u8(),
        data: vec![0x11; 100],
    };
    assert!(reassembler.insert(f0, 1000).is_ok());

    let mismatched_total = FragmentPayload {
        fragment_id: [2; 8],
        index: 1,
        total: 3,
        original_type: MessageType::Announce.as_u8(),
        data: vec![0x22; 100],
    };
    assert_eq!(
        reassembler.insert(mismatched_total, 1001),
        Err(WireError::InvalidFragment)
    );

    // 3. Reject oversized assembly exceeding max_frame_bytes(Announce) while PRESERVING active stream (M9)
    let announce_cap = DecodeLimits::canonical().max_frame_bytes(MessageType::Announce.as_u8());
    let big_f0 = FragmentPayload {
        fragment_id: [3; 8],
        index: 0,
        total: 2,
        original_type: MessageType::Announce.as_u8(),
        data: vec![0xaa; announce_cap - 10],
    };
    assert!(reassembler.insert(big_f0, 1002).is_ok());
    let big_f1 = FragmentPayload {
        fragment_id: [3; 8],
        index: 1,
        total: 2,
        original_type: MessageType::Announce.as_u8(),
        data: vec![0xbb; 11],
    };
    assert!(matches!(
        reassembler.insert(big_f1, 1003),
        Err(WireError::PayloadTooLarge { .. })
    ));
    // Active stream is preserved so an honest chunk can still complete it
    assert_eq!(reassembler.active_stream_count(), 2);
    let honest_f1 = FragmentPayload {
        fragment_id: [3; 8],
        index: 1,
        total: 2,
        original_type: MessageType::Announce.as_u8(),
        data: vec![0xcc; 10],
    };
    assert!(matches!(
        reassembler.insert(honest_f1, 1004),
        Ok(bitchat_wire::ReassemblyStatus::Completed { .. })
    ));
    assert_eq!(reassembler.active_stream_count(), 1);

    // 4. TTL expiration clears stale stream
    assert_eq!(reassembler.prune_expired(12_000), 1);
    assert_eq!(reassembler.active_stream_count(), 0);
    assert_eq!(reassembler.total_buffered_bytes(), 0);
}

#[test]
fn gcs_filter_zero_false_negatives_trimming_and_edge_cases() {
    // Out-of-range params decode safely to empty
    assert!(gcs_decode_to_sorted_set(0, 100, &[0xaa]).is_empty());
    assert!(gcs_decode_to_sorted_set(33, 100, &[0xaa]).is_empty());
    assert!(gcs_decode_to_sorted_set(10, 0, &[0xaa]).is_empty());
    assert!(gcs_decode_to_sorted_set(10, 1, &[0xaa]).is_empty());
    assert!(gcs_decode_to_sorted_set(10, 100, &[]).is_empty());

    // Build filter over 40 distinct 16-byte IDs
    let ids: Vec<[u8; 16]> = (0u8..40)
        .map(|i| {
            let mut id = [0u8; 16];
            id[0] = i;
            id[15] = i.wrapping_mul(37);
            id
        })
        .collect();
    let id_refs: Vec<&[u8]> = ids.iter().map(|id| id.as_slice()).collect();

    let params = gcs_build_filter(&id_refs, 512, 0.01);
    assert_eq!(params.included_count, 40);
    assert!(params.data.len() <= 512);

    let decoded = gcs_decode_to_sorted_set(params.p, params.m, &params.data);
    // Strict zero false negatives for every included ID
    for id in &ids {
        assert!(gcs_contains_id(&decoded, params.m, id));
    }

    // Tight byte budget forces tail trimming; every prefix ID up to included_count is still present
    let trimmed = gcs_build_filter(&id_refs, 16, 0.01);
    assert!(trimmed.data.len() <= 16);
    assert!(trimmed.included_count > 0 && trimmed.included_count < 40);
    let trimmed_set = gcs_decode_to_sorted_set(trimmed.p, trimmed.m, &trimmed.data);
    for id in &ids[..trimmed.included_count] {
        assert!(gcs_contains_id(&trimmed_set, trimmed.m, id));
    }

    // SyncTypeFlags roundtrip + unknown high bit masking
    let flags = SyncTypeFlags::ANNOUNCE
        .union(SyncTypeFlags::MESSAGE)
        .union(SyncTypeFlags::GROUP_MESSAGE);
    let encoded = flags.encode().unwrap();
    assert_eq!(encoded.len(), 2); // bit 10 widens to 2 bytes
    assert_eq!(SyncTypeFlags::decode(&encoded), Some(flags));
    assert!(flags.contains_type(MessageType::GroupMessage));
    assert!(!flags.contains_type(MessageType::VoiceFrame));

    // Unknown high bits are masked off cleanly
    let with_unknown = SyncTypeFlags::decode(&[0x03, 0x80]).unwrap();
    assert_eq!(
        with_unknown,
        SyncTypeFlags::ANNOUNCE.union(SyncTypeFlags::MESSAGE)
    );
}

#[test]
fn outer_packet_rejects_bad_version_route_and_trailing_garbage() {
    // Bad version
    let bad_ver = BitchatPacket {
        version: 3,
        packet_type: MessageType::Message.as_u8(),
        sender_id: vec![1; 8],
        recipient_id: None,
        timestamp: 1,
        payload: vec![1, 2, 3],
        signature: None,
        ttl: 1,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    assert_eq!(encode(&bad_ver, false), Err(WireError::InvalidVersion(3)));

    // Empty hop in route rejected
    let bad_route = BitchatPacket {
        version: 2,
        packet_type: MessageType::Message.as_u8(),
        sender_id: vec![1; 8],
        recipient_id: Some(vec![2; 8]),
        timestamp: 1,
        payload: vec![1, 2, 3],
        signature: None,
        ttl: 1,
        route: Some(vec![vec![]]),
        is_rsr: false,
        wire_payload: None,
    };
    assert_eq!(encode(&bad_route, false), Err(WireError::InvalidRoute));

    // Trailing non-PKCS#7 garbage rejected
    let good = BitchatPacket {
        version: 1,
        packet_type: MessageType::Message.as_u8(),
        sender_id: vec![1; 8],
        recipient_id: None,
        timestamp: 1,
        payload: b"ok".to_vec(),
        signature: None,
        ttl: 3,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    let mut corrupted = encode(&good, false).unwrap();
    corrupted.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    assert!(decode(&corrupted).is_err());

    // FrameLengthCheck handles incomplete & invalid prefixes
    assert_eq!(
        expected_frame_length(&[1, 2, 3]),
        FrameLengthCheck::Incomplete
    );
    assert_eq!(expected_frame_length(&[99; 30]), FrameLengthCheck::Invalid);

    // PKCS#7 pad no-ops when >255 needed
    assert_eq!(pad(&[1, 2, 3], 300), vec![1, 2, 3]);

    // split_frame_into_fragments rejects empty/zero chunk
    assert!(split_frame_into_fragments(&[], 0x02, [0; 8], 64).is_err());
    assert!(split_frame_into_fragments(&[1, 2, 3], 0x02, [0; 8], 0).is_err());
}

#[test]
fn wire_descriptions_limits_sync_caps_compression_and_helpers_coverage() {
    use bitchat_wire::{
        compute_packet_id, file_transfer_limits, max_deflate_ratio, NoisePayloadType,
        RequestSyncPacket, SyncTypeFlags, MAX_DEFLATE_RATIO, MAX_MEDIA_DEFLATE_RATIO,
    };

    // 1. Exhaustive MessageType::description and NoisePayloadType::description checks
    let all_msg_types = [
        (MessageType::Announce, "announce"),
        (MessageType::Message, "message"),
        (MessageType::Leave, "leave"),
        (MessageType::CourierEnvelope, "courierEnvelope"),
        (MessageType::NoiseHandshake, "noiseHandshake"),
        (MessageType::NoiseEncrypted, "noiseEncrypted"),
        (MessageType::Fragment, "fragment"),
        (MessageType::RequestSync, "requestSync"),
        (MessageType::FileTransfer, "fileTransfer"),
        (MessageType::BoardPost, "boardPost"),
        (MessageType::PrekeyBundle, "prekeyBundle"),
        (MessageType::GroupMessage, "groupMessage"),
        (MessageType::Ping, "ping"),
        (MessageType::Pong, "pong"),
        (MessageType::NostrCarrier, "nostrCarrier"),
        (MessageType::VoiceFrame, "voiceFrame"),
        (MessageType::AnnounceV2, "announceV2"),
    ];
    for (mt, desc) in all_msg_types {
        assert_eq!(MessageType::from_u8(mt.as_u8()), Some(mt));
        assert_eq!(mt.description(), desc);
    }

    let all_noise_types = [
        (NoisePayloadType::PrivateMessage, "privateMessage"),
        (NoisePayloadType::ReadReceipt, "readReceipt"),
        (NoisePayloadType::Delivered, "delivered"),
        (NoisePayloadType::GroupInvite, "groupInvite"),
        (NoisePayloadType::GroupKeyUpdate, "groupKeyUpdate"),
        (NoisePayloadType::VoiceFrame, "voiceFrame"),
        (NoisePayloadType::VerifyChallenge, "verifyChallenge"),
        (NoisePayloadType::VerifyResponse, "verifyResponse"),
        (NoisePayloadType::Vouch, "vouch"),
        (NoisePayloadType::PrivateFile, "privateFile"),
        (
            NoisePayloadType::AuthenticatedPeerState,
            "authenticatedPeerState",
        ),
        (NoisePayloadType::NostrRouteExchange, "nostrRouteExchange"),
        (NoisePayloadType::UwbHandshake, "uwbHandshake"),
        (NoisePayloadType::WifiBulkOffer, "wifiBulkOffer"),
        (NoisePayloadType::WifiBulkAccept, "wifiBulkAccept"),
    ];
    for (nt, desc) in all_noise_types {
        assert_eq!(NoisePayloadType::from_u8(nt.as_u8()), Some(nt));
        assert_eq!(nt.description(), desc);
    }

    // 2. file_transfer_limits::is_valid_payload & max_deflate_ratio helpers
    assert!(file_transfer_limits::is_valid_payload(
        file_transfer_limits::MAX_PAYLOAD_BYTES
    ));
    assert!(!file_transfer_limits::is_valid_payload(
        file_transfer_limits::MAX_PAYLOAD_BYTES + 1
    ));
    assert_eq!(
        max_deflate_ratio(MessageType::FileTransfer.as_u8()),
        MAX_MEDIA_DEFLATE_RATIO
    );
    assert_eq!(
        max_deflate_ratio(MessageType::NoiseEncrypted.as_u8()),
        MAX_MEDIA_DEFLATE_RATIO
    );
    assert_eq!(
        max_deflate_ratio(MessageType::Message.as_u8()),
        MAX_DEFLATE_RATIO
    );

    // 3. PeerCapabilities raw_value/contains/canonical + uppercase hex in PeerID
    let caps = PeerCapabilities::PRIVATE_MEDIA.union(PeerCapabilities::PRIVATE_MEDIA_RECEIPTS);
    assert_eq!(caps.raw_value(), 0x0300);
    assert!(caps.contains(PeerCapabilities::PRIVATE_MEDIA));
    assert!(caps.contains(PeerCapabilities::PRIVATE_MEDIA_RECEIPTS));
    assert!(!PeerCapabilities::EMPTY.contains(PeerCapabilities::PRIVATE_MEDIA));
    assert_eq!(PeerCapabilities::decode_canonical(&[0x01; 9]), None);

    // 4. SyncTypeFlags raw_value/union/contains_type/decode & RequestSyncPacket::decode_with_cap
    let flags = SyncTypeFlags::ANNOUNCE.union(SyncTypeFlags::MESSAGE);
    assert_eq!(
        flags.raw_value(),
        SyncTypeFlags::ANNOUNCE.raw_value() | SyncTypeFlags::MESSAGE.raw_value()
    );
    assert!(flags.contains_type(MessageType::Announce));
    assert!(flags.contains_type(MessageType::Message));
    assert!(!flags.contains_type(MessageType::FileTransfer));
    assert!(SyncTypeFlags::decode(&[]).is_none());
    assert!(SyncTypeFlags::decode(&[0x01; 9]).is_none());
    assert_eq!(SyncTypeFlags::decode(&flags.encode().unwrap()), Some(flags));

    // RequestSyncPacket::decode_with_cap enforces max_accept_bytes strictly & parses uppercase hex fragment_id_filter
    let req = RequestSyncPacket {
        p: 8,
        m: 16,
        data: vec![0xaa; 32],
        types: Some(flags),
        since_timestamp: Some(1_700_000_000_000),
        fragment_id_filter: Some("0A1B2C3D4E5F6789".into()),
    };
    let req_bytes = req.encode().unwrap();
    let dec_req = RequestSyncPacket::decode_with_cap(&req_bytes, 32).unwrap();
    assert_eq!(dec_req.data, req.data);
    assert_eq!(
        dec_req.fragment_id_filter.as_deref(),
        Some("0A1B2C3D4E5F6789")
    );
    assert_eq!(
        RequestSyncPacket::decode_fragment_id_filter("0A1B2C3D4E5F6789,0a1b2c3d4e5f6789"),
        vec![[0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x67, 0x89]]
    );
    assert!(RequestSyncPacket::decode_with_cap(&req_bytes, 31).is_err());

    // 5. FragmentPayload::is_valid & FragmentReassembler::active_fragment_ids
    let bad_zero = FragmentPayload {
        fragment_id: [1; 8],
        index: 0,
        total: 0,
        original_type: MessageType::Message.as_u8(),
        data: vec![1],
    };
    assert!(!bad_zero.is_valid());
    let bad_idx = FragmentPayload {
        index: 2,
        total: 2,
        ..bad_zero.clone()
    };
    assert!(!bad_idx.is_valid());
    let good_frag = FragmentPayload {
        fragment_id: [0x42; 8],
        index: 0,
        total: 2,
        original_type: MessageType::Message.as_u8(),
        data: vec![1, 2, 3],
    };
    assert!(good_frag.is_valid());

    let mut reasm = FragmentReassembler::canonical();
    assert!(reasm.active_fragment_ids().is_empty());
    reasm.insert(good_frag, 1_000).unwrap();
    assert_eq!(reasm.active_fragment_ids(), vec![[0x42; 8]]);

    // 6. BitchatPacket methods: encode, compute_packet_id, retained_payload_bytes
    let pkt = BitchatPacket {
        version: 2,
        packet_type: MessageType::Message.as_u8(),
        sender_id: vec![0x11; 8],
        recipient_id: None,
        timestamp: 1_764_460_800_000,
        payload: b"hello ".repeat(40),
        signature: None,
        ttl: 5,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    let wire_bytes = pkt.encode(false).unwrap();
    assert_eq!(wire_bytes, encode(&pkt, false).unwrap());
    assert_eq!(pkt.compute_packet_id(), compute_packet_id(&pkt));
    assert_eq!(pkt.retained_payload_bytes(), pkt.payload.len());
    let decoded = decode(&wire_bytes).unwrap();
    assert!(decoded.retained_payload_bytes() > pkt.payload.len());

    // 7. Compression edge paths: threshold 99/100/512, incompressible data, exact size mismatch
    assert!(!bitchat_wire::compression::should_compress(&[b'a'; 99]));
    assert!(bitchat_wire::compression::should_compress(&[b'a'; 100]));
    assert!(bitchat_wire::compression::should_compress(&[b'a'; 512]));
    let high_entropy: Vec<u8> = (0u8..=255).cycle().take(512).collect();
    assert!(!bitchat_wire::compression::should_compress(&high_entropy));
    assert!(bitchat_wire::compression::compress(&[b'a'; 99]).is_none());

    let sample = b"compressible text repeated many times! ".repeat(10);
    let comp = bitchat_wire::compression::compress(&sample).unwrap();
    assert_eq!(
        bitchat_wire::compression::decompress_exact(&comp, sample.len()).unwrap(),
        sample
    );
    assert!(bitchat_wire::compression::decompress_exact(&comp, sample.len() - 1).is_err());
    assert!(bitchat_wire::compression::decompress_exact(&comp, sample.len() + 1).is_err());
    assert!(bitchat_wire::compression::decompress_exact(&[], 10).is_err());
    assert!(bitchat_wire::compression::decompress_exact(&comp, 0).is_err());
}

#[test]
fn ios_audit_wire_regression_suite() {
    use bitchat_wire::{
        gcs_derive_p, ReassemblyStatus, BROADCAST_RECIPIENT_ID, MAX_FRAGMENT_COUNT,
    };

    // 1. PrivateMessagePacket rejects empty message_id on encode and decode
    let empty_id = PrivateMessagePacket {
        message_id: String::new(),
        content: "hello".into(),
    };
    assert_eq!(
        empty_id.encode(false),
        Err(WireError::MissingRequiredField("message_id"))
    );
    assert_eq!(
        empty_id.encode(true),
        Err(WireError::MissingRequiredField("message_id"))
    );
    let empty_id_wire = [0x00u8, 0x00, 0x01, 0x02, b'h', b'i'];
    assert!(matches!(
        PrivateMessagePacket::decode(&empty_id_wire),
        Err(WireError::InvalidPayload(_))
    ));

    // 2. SyncTypeFlags(0) encodes to None and omits TLV 0x04 in RequestSyncPacket
    assert_eq!(SyncTypeFlags::from_raw(0).encode(), None);
    let req_empty_types = RequestSyncPacket {
        p: 7,
        m: 128,
        data: vec![0x01],
        types: Some(SyncTypeFlags::from_raw(0)),
        since_timestamp: None,
        fragment_id_filter: None,
    };
    let wire_empty_types = req_empty_types.encode().unwrap();
    // 01 00 01 07 | 02 00 04 00 00 00 80 | 03 00 01 01 (15 bytes, no 0x04)
    assert_eq!(wire_empty_types.len(), 15);
    let decoded_empty_types = RequestSyncPacket::decode(&wire_empty_types).unwrap();
    assert_eq!(decoded_empty_types.types, None);

    // 3. Duplicate malformed TLV 0x04 does not clobber earlier valid types
    let mut with_bad_dup = RequestSyncPacket {
        p: 7,
        m: 128,
        data: vec![0x01],
        types: Some(SyncTypeFlags::PUBLIC_MESSAGES),
        since_timestamp: None,
        fragment_id_filter: None,
    }
    .encode()
    .unwrap();
    with_bad_dup.extend_from_slice(&[0x04, 0x00, 0x00]); // malformed 0-length 0x04
    let decoded_preserved = RequestSyncPacket::decode(&with_bad_dup).unwrap();
    assert_eq!(
        decoded_preserved.types,
        Some(SyncTypeFlags::PUBLIC_MESSAGES)
    );

    // 4. decode_fragment_id_filter ignores empty comma subsequences before cap 60
    let many_commas = format!("{}0011223344556677", ",".repeat(60));
    assert_eq!(
        RequestSyncPacket::decode_fragment_id_filter(&many_commas),
        vec![[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]]
    );

    // 5. GCS NaN & max_bytes == 0 edge cases match iOS
    assert_eq!(gcs_derive_p(f64::NAN), 2);
    let zero_cap = gcs_build_filter(&[&[0x11; 16]], 0, 0.01);
    assert_eq!(zero_cap.data, Vec::<u8>::new());
    assert_eq!(zero_cap.included_count, 0);
    assert_eq!(zero_cap.m, 1u32 << (zero_cap.p as u32));

    // 6. FragmentPayload enforces MAX_FRAGMENT_COUNT (10_000) and non-empty data
    let too_many = FragmentPayload {
        fragment_id: [1; 8],
        index: 0,
        total: MAX_FRAGMENT_COUNT + 1,
        original_type: MessageType::Message.as_u8(),
        data: vec![0xaa],
    };
    assert!(!too_many.is_valid());
    assert_eq!(too_many.encode(), Err(WireError::InvalidFragment));
    // Raw wire bytes with total = 10_001
    let mut bad_total_wire = vec![1u8; 8];
    bad_total_wire.extend_from_slice(&0u16.to_be_bytes());
    bad_total_wire.extend_from_slice(&(MAX_FRAGMENT_COUNT + 1).to_be_bytes());
    bad_total_wire.push(MessageType::Message.as_u8());
    bad_total_wire.push(0xaa);
    assert_eq!(
        FragmentPayload::decode(&bad_total_wire),
        Err(WireError::InvalidFragment)
    );
    // Raw wire bytes with empty chunk data
    let mut empty_chunk_wire = vec![1u8; 8];
    empty_chunk_wire.extend_from_slice(&0u16.to_be_bytes());
    empty_chunk_wire.extend_from_slice(&1u16.to_be_bytes());
    empty_chunk_wire.push(MessageType::Message.as_u8());
    assert_eq!(
        FragmentPayload::decode(&empty_chunk_wire),
        Err(WireError::InvalidFragment)
    );
    // split_frame_into_fragments rejects > 10_000 chunks
    let huge = vec![0x55u8; (MAX_FRAGMENT_COUNT as usize) + 1];
    assert_eq!(
        split_frame_into_fragments(&huge, MessageType::Message.as_u8(), [9; 8], 1),
        Err(WireError::InvalidFragment)
    );

    // 7. FragmentReassembler: single-fragment doesn't evict active streams, duplicates don't refresh TTL,
    //    broadcast mismatch rejected, global byte cap enforced, and insert_packet blocks RSR smuggling
    let mut reasm = FragmentReassembler::with_byte_budget(DecodeLimits::canonical(), 1, 200, 1_000);
    let active_f0 = FragmentPayload {
        fragment_id: [0x10; 8],
        index: 0,
        total: 2,
        original_type: MessageType::Message.as_u8(),
        data: vec![0xaa; 50],
    };
    assert!(matches!(
        reasm.insert_scoped([1; 8], active_f0.clone(), true, false, 1_000),
        Ok(ReassemblyStatus::InProgress { received: 1, .. })
    ));
    // Mixing directed chunk into broadcast stream is rejected
    assert_eq!(
        reasm.insert_scoped(
            [1; 8],
            FragmentPayload {
                index: 1,
                ..active_f0.clone()
            },
            false,
            false,
            1_050
        ),
        Err(WireError::InvalidFragment)
    );
    // Single-fragment packet completes WITHOUT evicting active stream even when max_streams == 1
    let single = FragmentPayload {
        fragment_id: [0x20; 8],
        index: 0,
        total: 1,
        original_type: MessageType::Message.as_u8(),
        data: vec![0xbb; 20],
    };
    assert!(matches!(
        reasm.insert_scoped([2; 8], single, true, false, 1_100),
        Ok(ReassemblyStatus::Completed { .. })
    ));
    assert_eq!(reasm.active_stream_count(), 1);
    // Duplicate non-RSR chunk does NOT extend TTL
    assert!(matches!(
        reasm.insert_scoped([1; 8], active_f0, true, false, 1_900),
        Ok(ReassemblyStatus::Duplicate { .. })
    ));
    assert_eq!(reasm.prune_expired(2_001), 1);
    assert_eq!(reasm.active_stream_count(), 0);

    // 8. insert_packet blocks inner-RSR smuggling & relayed/RSR fragmented REQUEST_SYNC
    let mut pkt_reasm = FragmentReassembler::canonical();
    let inner_rsr = BitchatPacket {
        version: 1,
        packet_type: MessageType::Message.as_u8(),
        sender_id: vec![0x33; 8],
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        timestamp: 1_700_000_000_000,
        payload: b"hello".to_vec(),
        signature: None,
        ttl: 5,
        route: None,
        is_rsr: true,
        wire_payload: None,
    };
    let inner_bytes = encode(&inner_rsr, false).unwrap();
    let frags =
        split_frame_into_fragments(&inner_bytes, MessageType::Message.as_u8(), [0x77; 8], 16)
            .unwrap();
    assert!(frags.len() >= 2);
    for (idx, f) in frags.iter().enumerate() {
        let outer = BitchatPacket {
            version: 1,
            packet_type: MessageType::Fragment.as_u8(),
            sender_id: vec![0x33; 8],
            recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
            timestamp: 1_700_000_000_000,
            payload: f.encode().unwrap(),
            signature: None,
            ttl: 5,
            route: None,
            // Only first chunk has outer is_rsr; remaining chunks do NOT -> smuggling attempt!
            is_rsr: idx == 0,
            wire_payload: None,
        };
        let res = pkt_reasm.insert_packet(&outer, 5_000 + idx as u64);
        if idx + 1 < frags.len() {
            assert_eq!(res, Ok(None));
        } else {
            assert_eq!(res, Err(WireError::InvalidFragment));
        }
    }

    // Relayed fragmented REQUEST_SYNC (ttl != 0) rejected
    let req_sync_frag = FragmentPayload {
        fragment_id: [0x88; 8],
        index: 0,
        total: 1,
        original_type: MessageType::RequestSync.as_u8(),
        data: vec![0x01; 20],
    };
    let bad_req_outer = BitchatPacket {
        version: 1,
        packet_type: MessageType::Fragment.as_u8(),
        sender_id: vec![0x44; 8],
        recipient_id: None,
        timestamp: 1_700_000_000_000,
        payload: req_sync_frag.encode().unwrap(),
        signature: None,
        ttl: 1,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    assert_eq!(
        pkt_reasm.insert_packet(&bad_req_outer, 6_000),
        Err(WireError::InvalidFragment)
    );
}

#[test]
fn android_fragment_policy_plan_overhead_lifetime_and_first_wins() {
    use bitchat_wire::{
        compute_outbound_fragment_data_size, plan_outbound_fragments, ANDROID_ENTRY_OVERHEAD_BYTES,
        ANDROID_MAX_STREAMS, DEFAULT_MAX_ASSEMBLY_LIFETIME_MS, FRAGMENT_IDLE_EVICTION_MS,
    };

    // 1. Outbound route-aware chunk sizing & planning
    let no_route_sz = compute_outbound_fragment_data_size(true, None).unwrap();
    let five_hop_sz = compute_outbound_fragment_data_size(true, Some(5)).unwrap();
    assert!(five_hop_sz + 40 <= no_route_sz);
    assert_eq!(compute_outbound_fragment_data_size(true, Some(100)), None);

    let big_pkt = BitchatPacket {
        version: 2,
        packet_type: MessageType::FileTransfer.as_u8(),
        sender_id: vec![0x11; 8],
        recipient_id: Some(vec![0x22; 8]),
        timestamp: 1_700_000_000_000,
        payload: (0..2_000).map(|i| (i % 251) as u8).collect(),
        signature: None,
        ttl: 7,
        route: Some(vec![vec![0xaa; 8], vec![0xbb; 8]]),
        is_rsr: false,
        wire_payload: None,
    };
    let frags = plan_outbound_fragments(&big_pkt, [0x42; 8], 256, Some(10_000)).unwrap();
    assert!(frags.len() > 2);
    assert!(frags
        .iter()
        .all(|f| f.version == 2 && f.route == big_pkt.route));

    // Reassemble with android_compat() policy (per-entry 64B overhead + non-evicting caps)
    let mut reasm = FragmentReassembler::android_compat();
    for (i, frag) in frags.iter().enumerate() {
        let out = reasm
            .insert_packet(frag, 1_000 + (i as u64) * 15_000)
            .unwrap();
        if i + 1 < frags.len() {
            assert!(out.is_none());
            assert!(reasm.total_buffered_bytes() >= (i + 1) * ANDROID_ENTRY_OVERHEAD_BYTES);
        } else {
            let recovered = out.expect("reassembled");
            assert_eq!(recovered.payload, big_pkt.payload);
            assert_eq!(reasm.total_buffered_bytes(), 0);
        }
    }

    // Fragments of a solicited sync response keep the RSR flag; receivers drop TTL-0
    // fragments without it.
    for is_rsr in [false, true] {
        let response = BitchatPacket {
            ttl: 0,
            is_rsr,
            ..big_pkt.clone()
        };
        let frags = plan_outbound_fragments(&response, [0x43; 8], 256, None).unwrap();
        assert!(frags.len() > 2);
        let mut reasm = FragmentReassembler::android_compat();
        let mut recovered = None;
        for frag in &frags {
            assert_eq!((frag.ttl, frag.is_rsr), (0, is_rsr));
            recovered = reasm.insert_packet(frag, 1_000).unwrap();
        }
        let recovered = recovered.expect("reassembled");
        assert_eq!(recovered.payload, response.payload);
        assert_eq!(recovered.is_rsr, is_rsr);
    }

    // 2. Differing duplicate at held index is rejected without destroying active stream
    let f0 = FragmentPayload {
        fragment_id: [0x55; 8],
        index: 0,
        total: 2,
        original_type: MessageType::Message.as_u8(),
        data: vec![1, 2, 3, 4],
    };
    assert!(reasm
        .insert_scoped([0x11; 8], f0.clone(), true, false, 10_000)
        .is_ok());
    let charged_after_f0 = reasm.total_buffered_bytes();
    assert_eq!(charged_after_f0, 4 + ANDROID_ENTRY_OVERHEAD_BYTES);

    let tampered = FragmentPayload {
        data: vec![9, 9, 9, 9],
        ..f0.clone()
    };
    assert_eq!(
        reasm.insert_scoped([0x11; 8], tampered, true, false, 10_500),
        Err(WireError::InvalidFragment)
    );
    assert_eq!(reasm.total_buffered_bytes(), charged_after_f0);
    assert_eq!(reasm.active_stream_infos().len(), 1);

    // 3. Slow-loris hard lifetime cap (300 s) reaps streams even with fresh chunks every 20 s
    reasm.clear();
    assert_eq!(reasm.total_buffered_bytes(), 0);
    let mut now = 1_000u64;
    let start = now;
    let mut idx = 0u16;
    while now - start <= DEFAULT_MAX_ASSEMBLY_LIFETIME_MS {
        let chunk = FragmentPayload {
            fragment_id: [0x77; 8],
            index: idx,
            total: 10_000,
            original_type: MessageType::FileTransfer.as_u8(),
            data: vec![0x01],
        };
        assert!(reasm
            .insert_scoped([0x11; 8], chunk, true, false, now)
            .is_ok());
        idx += 1;
        now += 20_000;
    }
    assert!(reasm.total_buffered_bytes() > 0);
    assert_eq!(reasm.prune_expired(now), 1);
    assert_eq!(reasm.total_buffered_bytes(), 0);

    // 4. Non-evicting stream count cap rejects the 65th stream while preserving existing 64
    for s in 0..ANDROID_MAX_STREAMS {
        let mut fid = [0u8; 8];
        fid[0] = s as u8;
        let p = FragmentPayload {
            fragment_id: fid,
            index: 0,
            total: 2,
            original_type: MessageType::Message.as_u8(),
            data: vec![0xaa],
        };
        assert!(reasm
            .insert_scoped([0x11; 8], p, true, false, 50_000)
            .is_ok());
    }
    let overflow_stream = FragmentPayload {
        fragment_id: [0xff; 8],
        index: 0,
        total: 2,
        original_type: MessageType::Message.as_u8(),
        data: vec![0xaa],
    };
    assert_eq!(
        reasm.insert_scoped([0x11; 8], overflow_stream.clone(), true, false, 50_000),
        Err(WireError::InvalidFragment)
    );
    assert_eq!(reasm.active_stream_count(), ANDROID_MAX_STREAMS);

    // 5. Once the streams have been idle for a while, a new one replaces the longest-idle.
    let idle_at = 50_000 + FRAGMENT_IDLE_EVICTION_MS;
    assert_eq!(
        reasm.insert_scoped([0x22; 8], overflow_stream.clone(), true, false, idle_at - 1),
        Err(WireError::InvalidFragment)
    );
    let mut second_half = overflow_stream.clone();
    second_half.index = 1;
    assert!(reasm
        .insert_scoped([0x22; 8], overflow_stream, true, false, idle_at)
        .is_ok());
    assert_eq!(reasm.active_stream_count(), ANDROID_MAX_STREAMS);
    assert!(reasm
        .insert_scoped([0x22; 8], second_half, true, false, idle_at + 1)
        .is_ok());
    assert_eq!(reasm.active_stream_count(), ANDROID_MAX_STREAMS - 1);
}
