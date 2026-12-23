use bitchat_wire::{
    adts_frame_aac_16k_mono, encode_reaction, encode_reply, encode_reply_bounded,
    is_stable_private_media_id, mesh_message_stable_id, parse_reaction, parse_reply,
    private_media_stable_id, reply_body_of, reply_matches_snippet, reply_snippet, AnnounceV2Packet,
    CourierEnvelope, MeshPingPayload, NostrCarrierDirection, NostrCarrierPacket, ParsedReaction,
    ParsedReply, PeerCapabilities, PrekeyBundle, PrekeyEntry, RemoteMediaDescriptor,
    RemoteMediaKind, VoiceBurstCodec, VoiceBurstKind, VoiceBurstPacket, VoiceBurstPacketizer,
    ANNOUNCE_V2_TAG_BLOCK_SIZE, COURIER_MAX_COPIES, REMOTE_MEDIA_MAX_PLAINTEXT_BYTES,
    VOICE_BURST_MAX_CONTENT_BYTES,
};

#[test]
fn voice_burst_golden_vectors_packetizer_and_adts() {
    let burst_id = [1, 2, 3, 4, 5, 6, 7, 8];
    let start = VoiceBurstPacket {
        burst_id,
        sequence: 0,
        kind: VoiceBurstKind::Start {
            codec: VoiceBurstCodec::AacLc16kMono,
        },
        group_id: None,
    };
    assert_eq!(
        start.encode().unwrap(),
        vec![1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 1, 1]
    );
    assert_eq!(
        VoiceBurstPacket::decode(&start.encode().unwrap()).unwrap(),
        start
    );

    let end = VoiceBurstPacket {
        burst_id,
        sequence: 42,
        kind: VoiceBurstKind::End {
            total_data_packets: 41,
            duration_ms: 2_688,
        },
        group_id: None,
    };
    assert_eq!(
        end.encode().unwrap(),
        vec![1, 2, 3, 4, 5, 6, 7, 8, 0, 42, 2, 0, 41, 0, 0, 10, 0x80]
    );

    // Group-scoped golden vectors
    let group_id: [u8; 16] = core::array::from_fn(|i| 0xA0 + i as u8);
    let grp_frames = VoiceBurstPacket {
        burst_id,
        sequence: 5,
        kind: VoiceBurstKind::Frames {
            frames: vec![vec![9, 8], vec![7]],
        },
        group_id: Some(group_id),
    };
    let mut expected = Vec::new();
    expected.extend_from_slice(&burst_id);
    expected.extend_from_slice(&[0, 5, 0x80]);
    expected.extend_from_slice(&group_id);
    expected.extend_from_slice(&[0, 2, 9, 8, 0, 1, 7]);
    assert_eq!(grp_frames.encode().unwrap(), expected);
    assert_eq!(VoiceBurstPacket::decode(&expected).unwrap(), grp_frames);

    // Packetizer respects group header budget & drops oversized frames
    let mut pktz =
        VoiceBurstPacketizer::new(burst_id, VOICE_BURST_MAX_CONTENT_BYTES, Some(group_id));
    assert!(pktz.add_frame(&[0x11; 182]).is_empty());
    assert_eq!(pktz.dropped_frame_count(), 1);
    assert!(pktz.add_frame(&[0x11; 181]).is_empty());
    let flushed = pktz.flush();
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0].len(), 210);
    assert_eq!(pktz.data_packet_count(), 1);
    assert_eq!(pktz.next_sequence(), 2);

    // ADTS 7-byte header
    let adts = adts_frame_aac_16k_mono(&[1, 2, 3]).unwrap();
    assert_eq!(adts.len(), 10);
    assert_eq!(&adts[0..3], &[0xFF, 0xF1, 0x60]);
    assert_eq!(&adts[7..], &[1, 2, 3]);
}

#[test]
fn nostr_carrier_golden_bytes_and_validation() {
    let json = br#"{"id":"ab","kind":20000}"#;
    let pkt = NostrCarrierPacket {
        direction: NostrCarrierDirection::ToBridge,
        geohash: "u4pruy".into(),
        event_json: json.to_vec(),
    };
    let mut expected = vec![0x01, 0x00, 0x01, 0x03, 0x02, 0x00, 0x06];
    expected.extend_from_slice(b"u4pruy");
    expected.extend_from_slice(&[0x03, 0x00, json.len() as u8]);
    expected.extend_from_slice(json);
    assert_eq!(pkt.encode().unwrap(), expected);
    assert_eq!(NostrCarrierPacket::decode(&expected).unwrap(), pkt);
    assert!(pkt.has_valid_geohash());

    // Unknown TLV skipped for forward compatibility
    let mut with_unknown = expected.clone();
    with_unknown.extend_from_slice(&[0x7F, 0x00, 0x02, 0xaa, 0xbb]);
    assert_eq!(NostrCarrierPacket::decode(&with_unknown).unwrap(), pkt);

    // Duplicate TLV rejected
    let mut dup = expected.clone();
    dup.extend_from_slice(&[0x01, 0x00, 0x01, 0x03]);
    assert!(NostrCarrierPacket::decode(&dup).is_err());

    // Bridge geohash requires exact length 6
    let bad_bridge = NostrCarrierPacket {
        geohash: "u4pru".into(),
        ..pkt
    };
    assert!(!bad_bridge.has_valid_geohash());
}

#[test]
fn mesh_ping_prekey_bundle_announce_v2_and_courier_roundtrip() {
    let ping = MeshPingPayload {
        nonce: [0x12; 8],
        origin_ttl: 7,
    };
    let mut ping_bytes = ping.encode().to_vec();
    ping_bytes.extend_from_slice(&[0x99, 0x88]); // trailing forward-compat bytes allowed
    assert_eq!(MeshPingPayload::decode(&ping_bytes).unwrap(), ping);
    assert_eq!(MeshPingPayload::hop_count(7, 7), Some(1));
    assert_eq!(MeshPingPayload::hop_count(7, 5), Some(3));
    assert_eq!(MeshPingPayload::hop_count(5, 7), None);

    let bundle = PrekeyBundle {
        noise_static_public_key: [0x22; 32],
        prekeys: vec![
            PrekeyEntry {
                id: 1,
                public_key: [0x33; 32],
            },
            PrekeyEntry {
                id: 2,
                public_key: [0x44; 32],
            },
        ],
        generated_at: 1_764_460_800_000,
        signature: [0x55; 64],
    };
    let b_enc = bundle.encode().unwrap();
    assert_eq!(PrekeyBundle::decode(&b_enc).unwrap(), bundle);
    assert!(bundle.signable_bytes().starts_with(&[24])); // len("bitchat-prekey-bundle-v1") == 24

    // Duplicate prekey ID rejected
    let dup_bundle = PrekeyBundle {
        prekeys: vec![
            PrekeyEntry {
                id: 7,
                public_key: [0x33; 32],
            },
            PrekeyEntry {
                id: 7,
                public_key: [0x44; 32],
            },
        ],
        ..bundle
    };
    assert!(dup_bundle.encode().is_err());

    let ann_v2 = AnnounceV2Packet {
        epoch: 489_000,
        tag_block: [0xab; ANNOUNCE_V2_TAG_BLOCK_SIZE],
        capabilities: Some(PeerCapabilities(0x0105)),
        bridge_geohash: Some("u4pruy".into()),
    };
    let ann_enc = ann_v2.encode().unwrap();
    assert_eq!(AnnounceV2Packet::decode(&ann_enc).unwrap(), ann_v2);

    // Carry-only (copies == 1) omits TLV 0x04; copies > 8 clamped to 8
    let c1 = CourierEnvelope::new([0xcd; 16], 1_800_000_000_000, vec![1, 2, 3, 4], 1, None);
    let c1_enc = c1.encode().unwrap();
    assert_eq!(CourierEnvelope::decode(&c1_enc).unwrap(), c1);

    let c2 = CourierEnvelope::new(
        [0xcd; 16],
        1_800_000_000_000,
        vec![1, 2, 3, 4],
        99,
        Some(42),
    );
    assert_eq!(c2.copies, COURIER_MAX_COPIES);
    let c2_enc = c2.encode().unwrap();
    assert_eq!(CourierEnvelope::decode(&c2_enc).unwrap(), c2);
}

#[test]
fn identities_reactions_replies_and_remote_media_descriptor_match_ios_vectors() {
    // iOS PrivateMediaMessageIdentity v1 golden vector
    let id = private_media_stable_id(
        "0011223344556677",
        "8899aabbccddeeff",
        "img_20260725_105708_1CC2760D-76AA-40C3-8013-C7FAA6C2EF99.jpg",
    )
    .unwrap();
    assert_eq!(id, "media-910bd42c65060ab76bb6406f220c4516");
    assert!(is_stable_private_media_id(&id));
    assert!(private_media_stable_id("0011223344556677", "8899aabbccddeeff", "photo.jpg").is_none());

    // MeshMessageIdentity trims Swift whitespace identically regardless of case
    let m1 = mesh_message_stable_id("AABBCCDDEEFF0011", 1_700_000_000_000, "  hello\u{00A0}\n");
    let m2 = mesh_message_stable_id("aabbccddeeff0011", 1_700_000_000_000, "hello");
    assert_eq!(m1, m2);
    assert_eq!(m1.len(), 32);

    // Reactions
    let encoded_rx = encode_reaction("👍🏽", "abcdef1234567890");
    assert_eq!(encoded_rx, "[react:abcdef12:👍🏽]");
    assert_eq!(
        parse_reaction("  [react:abcdef12:👍🏽]\n"),
        Some(ParsedReaction {
            target_short_id: "abcdef12".into(),
            emoji: "👍🏽".into(),
        })
    );
    assert_eq!(parse_reaction("[react:abcdef12:12345]"), None); // >4 graphemes

    // Replies (including Swift CRLF grapheme behavior & 80-grapheme snippet limit)
    let encoded_rep = encode_reply("alice", "Meet at 5pm\nBring jackets", "On my way!");
    assert_eq!(
        encoded_rep,
        "> @alice: Meet at 5pm Bring jackets\nOn my way!"
    );
    assert_eq!(
        parse_reply(&encoded_rep),
        Some(ParsedReply {
            quoted_sender: "alice".into(),
            quoted_snippet: "Meet at 5pm Bring jackets".into(),
            body: "On my way!".into(),
        })
    );
    assert_eq!(parse_reply("> @alice: hi\r\nbody"), None);
    assert_eq!(
        parse_reply("> @alice: hi\r\nbody\nmore"),
        Some(ParsedReply {
            quoted_sender: "alice".into(),
            quoted_snippet: "hi\r\nbody".into(),
            body: "more".into(),
        })
    );
    assert_eq!(reply_body_of(&encoded_rep), "On my way!");
    assert_eq!(
        reply_snippet(&"👍🏽".repeat(100)),
        format!("{}…", "👍🏽".repeat(79))
    );
    assert!(reply_matches_snippet(
        "SEE YOU at…",
        "see you at noon",
        None
    ));

    let bounded = encode_reply_bounded("alice", &"é".repeat(80), &"b".repeat(100), 255);
    assert!(bounded.len() <= 255);
    let parsed_bounded = parse_reply(&bounded).unwrap();
    assert_eq!(parsed_bounded.quoted_sender, "alice");
    assert!(parsed_bounded.quoted_snippet.ends_with('…'));

    // RemoteMediaDescriptor parses iOS Apple-escaped marker & encodes canonical sorted-key JSON
    let ios_marker = concat!(
        "[bitchat-media:v1:eyJoIjoiMWQwODJkODY2ZjQ1OWM4ZWJlZDk1YzI0NDJlYWU1ZGYzYTM2OTMxOTcxN2ZmZD",
        "BmNDMxNWRiMzgwYjkyNmM0OSIsImsiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R4QVJFaE1VRlJZWEdCa2FHeHdkSG",
        "g4IiwibSI6ImltYWdlXC9qcGVnIiwibiI6InBob3RvLmpwZyIsInAiOiI2OTA3NThlMjk2MDlkZWViMjU2MTE0ZT",
        "I2OGJkMWVkZThjNGU3N2ViMjQwNjA0NGU0OTQzNDMzYTUyYTg1OThkIiwicyI6MTUsInUiOiJodHRwczpcL1wvbW",
        "VkaWEuZXhhbXBsZS5jb21cLzFkMDgyZDg2NmY0NTljOGViZWQ5NWMyNDQyZWFlNWRmM2EzNjkzMTk3MTdmZmQwZj",
        "QzMTVkYjM4MGI5MjZjNDkuYmluIiwidiI6MX0]"
    );
    let desc = RemoteMediaDescriptor::parse(ios_marker).expect("iOS marker parses");
    assert_eq!(desc.size_bytes, 15);
    assert_eq!(desc.mime_type, "image/jpeg");
    assert_eq!(desc.media_kind(), RemoteMediaKind::Image);
    assert_eq!(desc.local_file_name(), "photo.jpg");

    // Path traversal & unsafe extension sanitization
    let unsafe_desc = RemoteMediaDescriptor {
        file_name: "..\\secret.apk".into(),
        ..desc.clone()
    };
    assert_eq!(unsafe_desc.local_file_name(), "secret.jpg");

    // Size > 2 MiB rejected
    let too_big = RemoteMediaDescriptor {
        size_bytes: (REMOTE_MEDIA_MAX_PLAINTEXT_BYTES + 1) as u32,
        ..desc.clone()
    };
    assert!(RemoteMediaDescriptor::parse(&too_big.encode().unwrap()).is_none());
}
