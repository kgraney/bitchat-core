//! Our own tokens must decode, and junk or idle transfers must not cost good data.

use bitchat_wire::*;

fn frag(id: u8, index: u16, total: u16, n: usize) -> FragmentPayload {
    FragmentPayload {
        fragment_id: [id; 8],
        index,
        total,
        original_type: 0x22,
        data: vec![id; n],
    }
}

#[test]
fn idle_streams_make_room_for_an_active_one() {
    let mut r = FragmentReassembler::android_compat();
    // Stranger: abandoned streams fill the 4 MiB budget. Never completed.
    let mut now = 1_000u64;
    let mut filled = 0;
    'o: for s in 1..=20u8 {
        for i in 0..200u16 {
            if r.insert_scoped([s; 8], frag(s, i, 2000, 1200), true, false, now)
                .is_err()
            {
                break 'o;
            }
            filled += 1;
        }
    }
    assert!(filled > 3000, "filled {filled}");
    // Every one of those streams is now idle well past the 5 s idle rule.
    now += 10_000;
    let mut failed_at = None;
    for i in 0..400u16 {
        if let Err(e) = r.insert_scoped(
            [0xee; 8],
            frag(0xee, i, 400, 1200),
            true,
            false,
            now + u64::from(i),
        ) {
            failed_at = Some((i, format!("{e:?}")));
            break;
        }
    }
    assert_eq!(
        failed_at, None,
        "honest transfer rejected while only idle streams hold the budget"
    );
}

fn token(n: usize, dleq: bool) -> CashuToken {
    CashuToken {
        mint_url: "https://mint.example.com".into(),
        unit: "sat".into(),
        memo: None,
        proofs: (0..n)
            .map(|i| CashuProof {
                id: "009a1f293253e41e".into(),
                amount: 1,
                secret: format!("{i:064x}"),
                c: format!("02{:064x}", i + 1),
                dleq: dleq.then(|| CashuDleq {
                    e: "11".repeat(32),
                    s: "22".repeat(32),
                    r: Some("33".repeat(32)),
                }),
            })
            .collect(),
    }
}

#[test]
fn cashu_v4_roundtrip_at_proof_cap() {
    let s = cashu_encode_v4_token(&token(256, true)).unwrap();
    assert!(
        cashu_decode_full_tokens(&s).is_ok(),
        "own V4 token of {} chars rejected",
        s.len()
    );
}

#[test]
fn cashu_v3_roundtrip_at_proof_cap() {
    let s = cashu_encode_v3_token(&token(256, false)).unwrap();
    assert!(
        cashu_decode_full_tokens(&s).is_ok(),
        "own V3 token of {} chars rejected",
        s.len()
    );
}

#[test]
fn private_media_id_full_and_short_ids_converge() {
    let (a, b) = ([0x11u8; 32], [0x22u8; 32]);
    let f = "voice_0011223344556677.m4a";
    assert_eq!(
        private_media_stable_id(&hex::encode(a), &hex::encode(b), f),
        private_media_stable_id(&short_peer_id_hex(&a), &short_peer_id_hex(&b), f)
    );
}

#[test]
fn resync_skips_an_invalid_header_in_junk() {
    let good = encode(
        &BitchatPacket {
            version: 1,
            packet_type: 2,
            sender_id: vec![0x11; 8],
            recipient_id: None,
            timestamp: 10_000,
            payload: b"hi".to_vec(),
            signature: None,
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        },
        false,
    )
    .unwrap();
    // junk, then a "header" with the compressed flag and payload length 0
    let mut buf = vec![0x00, 1, 0x22, 7];
    buf.extend_from_slice(&[0; 8]);
    buf.push(0x04);
    buf.extend_from_slice(&[0, 0]);
    buf.extend_from_slice(&good);
    let mut a = NotificationStreamAssembler::new();
    assert_eq!(a.append_chunk(&buf, 1), vec![good]);
}

#[test]
fn board_wire_rejects_duplicate_tlvs_and_urgent_peek_spoofing() {
    use bitchat_wire::{
        board_wire_urgent_flag, BoardPostPacket, BoardTombstonePacket, BoardWire, BOARD_URGENT_FLAG,
    };

    let post = BoardPostPacket {
        post_id: [0x11; 16],
        geohash: "9q8yy".into(),
        content: "Emergency".into(),
        author_signing_key: [0x22; 32],
        author_nickname: "alice".into(),
        created_at_ms: 1_000,
        expires_at_ms: 2_000,
        flags: BOARD_URGENT_FLAG,
        signature: [0x33; 64],
    };
    let encoded_urgent = BoardWire::Post(post.clone()).encode().unwrap();
    assert!(board_wire_urgent_flag(&encoded_urgent));

    // Prepending a duplicate TLV_FLAGS = 0x00 must be rejected by both decode and urgent peek.
    let mut suppressed = vec![0x09, 0x00, 0x01, 0x00];
    suppressed.extend_from_slice(&encoded_urgent);
    assert!(BoardWire::decode(&suppressed).is_err());
    assert!(!board_wire_urgent_flag(&suppressed));

    // Prepending TLV_FLAGS = 0x01 onto a tombstone must be rejected by both decode and urgent peek.
    let tomb = BoardTombstonePacket {
        post_id: [0x11; 16],
        author_signing_key: [0x22; 32],
        deleted_at_ms: 1_500,
        signature: [0x44; 64],
    };
    let mut spoofed_tomb = vec![0x09, 0x00, 0x01, 0x01];
    spoofed_tomb.extend_from_slice(&BoardWire::Tombstone(tomb).encode().unwrap());
    assert!(BoardWire::decode(&spoofed_tomb).is_err());
    assert!(!board_wire_urgent_flag(&spoofed_tomb));

    // Truncated trailing bytes must fail closed in urgent peek.
    assert!(!board_wire_urgent_flag(&[
        0x01, 0x00, 0x01, 0x01, 0x09, 0x00, 0x01, 0x01, 0xFF, 0xFF, 0xFF
    ]));
}

#[test]
fn cashu_v3_dedups_non_canonical_mint_urls_and_bounds_pre_decode_alloc() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use bitchat_wire::{cashu_bare_token_with_max_len, cashu_decode_token};

    let json = r#"{"token":[{"mint":"https://mint.example.com","proofs":[{"amount":100,"secret":"s1"}]},{"mint":"https://MINT.example.com","proofs":[{"amount":100,"secret":"s1"}]},{"mint":"https://mint.example.com:443/","proofs":[{"amount":100,"secret":"s1"}]}]}"#;
    let tok = format!("cashuA{}", URL_SAFE_NO_PAD.encode(json.as_bytes()));
    assert!(cashu_decode_token(&tok, true).is_none());
    let display = cashu_decode_token(&tok, false).unwrap();
    assert_eq!(display.amount, None);

    // Oversized percent-encoded input is rejected immediately without unbounded allocation.
    let huge = format!("cashuA{}", "%41".repeat(100));
    assert!(cashu_bare_token_with_max_len(&huge, 50).is_none());
}

#[test]
fn fragment_reassembler_completes_at_byte_budget_and_preserves_idle_streams_on_rejection() {
    use bitchat_wire::{
        FragmentPayload, FragmentReassembler, FragmentReassemblerPolicy, MessageType,
        ReassemblyStatus,
    };

    // Completing chunk at the exact byte budget must not deadlock under android_compat.
    let mut policy = FragmentReassemblerPolicy::android_compat();
    policy.max_total_buffered_bytes = 400;
    let mut r = FragmentReassembler::with_policy(policy);
    let sender = [0x11; 8];
    let fid = [0x22; 8];
    let f0 = FragmentPayload {
        fragment_id: fid,
        index: 0,
        total: 2,
        original_type: MessageType::Message.as_u8(),
        data: vec![0xAA; 200],
    };
    assert!(matches!(
        r.insert_scoped(sender, f0, false, false, 1_000).unwrap(),
        ReassemblyStatus::InProgress { .. }
    ));
    // f1 would exceed 400-byte budget if buffered (264 + 264 = 528 > 400), but completes immediately!
    let f1 = FragmentPayload {
        fragment_id: fid,
        index: 1,
        total: 2,
        original_type: MessageType::Message.as_u8(),
        data: vec![0xBB; 200],
    };
    let done = r.insert_scoped(sender, f1, false, false, 1_010).unwrap();
    assert!(matches!(done, ReassemblyStatus::Completed { .. }));
    assert_eq!(r.total_buffered_bytes(), 0);

    // Unfittable chunk must not wipe idle streams before failing with PayloadTooLarge.
    policy.max_total_buffered_bytes = 500;
    let mut r2 = FragmentReassembler::with_policy(policy);
    let active_f = FragmentPayload {
        fragment_id: [1; 8],
        index: 0,
        total: 3,
        original_type: MessageType::Message.as_u8(),
        data: vec![1; 200], // 264 charged
    };
    let idle_f = FragmentPayload {
        fragment_id: [2; 8],
        index: 0,
        total: 3,
        original_type: MessageType::Message.as_u8(),
        data: vec![2; 100], // 164 charged
    };
    r2.insert_scoped([2; 8], idle_f, false, false, 1_000)
        .unwrap();
    r2.insert_scoped([1; 8], active_f, false, false, 10_000)
        .unwrap();
    // Incoming new chunk needs 364 bytes; even evicting the 164-byte idle stream leaves 264+364=628 > 500.
    let too_big = FragmentPayload {
        fragment_id: [3; 8],
        index: 0,
        total: 2,
        original_type: MessageType::Message.as_u8(),
        data: vec![3; 300],
    };
    assert!(r2
        .insert_scoped([3; 8], too_big, false, false, 10_000)
        .is_err());
    assert_eq!(r2.active_stream_infos().len(), 2);
}

#[test]
fn filename_sanitizers_block_dangerous_extensions_and_control_bytes() {
    use bitchat_wire::{
        is_safe_media_filename, sanitize_incoming_filename, AllowedMimeType, RemoteMediaDescriptor,
    };

    assert_eq!(
        sanitize_incoming_filename(
            Some("invoice.html"),
            AllowedMimeType::ApplicationOctetStream
        ),
        "invoice.bin"
    );
    assert_eq!(
        sanitize_incoming_filename(Some("x.svg"), AllowedMimeType::ImagePng),
        "x.png"
    );
    assert_eq!(
        sanitize_incoming_filename(Some("_. "), AllowedMimeType::ImageJpeg),
        "img.jpg"
    );
    let long_jpg = format!("{}.jpg", "a".repeat(260));
    let sanitized_long = sanitize_incoming_filename(Some(&long_jpg), AllowedMimeType::ImageJpeg);
    assert!(sanitized_long.ends_with(".jpg"));
    assert!(sanitized_long.len() <= 255);
    assert!(is_safe_media_filename(&sanitized_long));

    // O(N) leading dots must finish instantaneously.
    let dots = ".".repeat(65_535);
    assert_eq!(
        sanitize_incoming_filename(Some(&dots), AllowedMimeType::ImageJpeg),
        "img.jpg"
    );

    // RemoteMediaDescriptor::local_file_name must stay <= 255 UTF-8 bytes and strip NUL / leading dots.
    let desc = RemoteMediaDescriptor {
        url: "https://example.com/blob".into(),
        key: "A".repeat(43),
        cipher_sha256: "a".repeat(64),
        plain_sha256: "b".repeat(64),
        mime_type: "image/webp".into(),
        file_name: format!("{}.webp", "🔥".repeat(64)),
        size_bytes: 128,
    };
    let name = desc.local_file_name();
    assert!(name.len() <= 255);
    assert!(name.ends_with(".webp"));

    let bad_desc = RemoteMediaDescriptor {
        file_name: "../pic\0\r\n.jpg".into(),
        ..desc
    };
    let clean = bad_desc.local_file_name();
    assert!(!clean.contains('\0'));
    assert!(!clean.contains('\r'));
    assert!(!clean.starts_with('.'));
    assert!(clean.ends_with(".jpg"));
}

#[test]
fn packet_encode_rejects_non_64_byte_signature() {
    let pkt = BitchatPacket {
        version: 1,
        packet_type: 2,
        sender_id: vec![0x11; 8],
        recipient_id: None,
        timestamp: 10_000,
        payload: b"hello".to_vec(),
        signature: Some(vec![0xAA; 32]),
        ttl: 3,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    assert!(encode(&pkt, false).is_err());
}

#[test]
fn remote_media_descriptor_parse_bounds_and_rejects_empty_url() {
    use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;

    let valid = RemoteMediaDescriptor {
        url: "https://blossom.example.com/blob".into(),
        key: URL_SAFE_NO_PAD.encode([0x42u8; 32]),
        cipher_sha256: "a".repeat(64),
        plain_sha256: "b".repeat(64),
        mime_type: "image/jpeg".into(),
        file_name: "photo.jpg".into(),
        size_bytes: 512,
    };
    let encoded = valid.encode().unwrap();
    assert_eq!(RemoteMediaDescriptor::parse(&encoded), Some(valid.clone()));

    // Padded base64url marker payload & padded key still decode cleanly.
    let inner_b64 = encoded
        .strip_prefix(REMOTE_MEDIA_MARKER_PREFIX)
        .unwrap()
        .strip_suffix(REMOTE_MEDIA_MARKER_SUFFIX)
        .unwrap();
    let json_bytes = URL_SAFE_NO_PAD.decode(inner_b64).unwrap();
    let padded_marker = format!(
        "{REMOTE_MEDIA_MARKER_PREFIX}{}{REMOTE_MEDIA_MARKER_SUFFIX}",
        URL_SAFE.encode(&json_bytes)
    );
    assert_eq!(
        RemoteMediaDescriptor::parse(&padded_marker),
        Some(valid.clone())
    );

    // Empty / whitespace-only URL is rejected.
    let empty_url = RemoteMediaDescriptor {
        url: "   ".into(),
        ..valid.clone()
    }
    .encode()
    .unwrap();
    assert!(RemoteMediaDescriptor::parse(&empty_url).is_none());

    // Oversized mime_type (> 128) and file_name (> 1024) are rejected.
    let huge_mime = RemoteMediaDescriptor {
        mime_type: format!("image/{}", "x".repeat(128)),
        ..valid.clone()
    }
    .encode()
    .unwrap();
    assert!(RemoteMediaDescriptor::parse(&huge_mime).is_none());

    let huge_name = RemoteMediaDescriptor {
        file_name: format!("{}.jpg", "a".repeat(1025)),
        ..valid.clone()
    }
    .encode()
    .unwrap();
    assert!(RemoteMediaDescriptor::parse(&huge_name).is_none());

    // Oversized raw marker payload (> 8192 bytes) is rejected before decoding.
    let giant = format!(
        "{REMOTE_MEDIA_MARKER_PREFIX}{}{REMOTE_MEDIA_MARKER_SUFFIX}",
        "A".repeat(8_200)
    );
    assert!(RemoteMediaDescriptor::parse(&giant).is_none());
}

#[test]
fn kiss_and_lora_reassembly_edge_cases() {
    // M-16a: kiss_encode must escape command byte when it equals KISS_FEND (0xC0) or KISS_FESC (0xDB).
    let encoded_fend_cmd = kiss_encode(b"hi", KISS_FEND);
    assert_eq!(
        encoded_fend_cmd,
        vec![KISS_FEND, KISS_FESC, KISS_TFEND, b'h', b'i', KISS_FEND]
    );
    let mut dec = KissStreamDecoder::new();
    // 0xC0 & 0x0F == KISS_CMD_DATA_FRAME (0x00), so round-trip must recover b"hi".
    assert_eq!(dec.append(&encoded_fend_cmd), vec![b"hi".to_vec()]);

    let encoded_fesc_cmd = kiss_encode(b"ok", KISS_FESC);
    assert_eq!(
        encoded_fesc_cmd,
        vec![KISS_FEND, KISS_FESC, KISS_TFESC, b'o', b'k', KISS_FEND]
    );

    // M-16b: Dangling KISS_FESC right before KISS_FEND must discard the truncated frame.
    let mut dec2 = KissStreamDecoder::new();
    let dangling = [KISS_FEND, KISS_CMD_DATA_FRAME, b'A', KISS_FESC, KISS_FEND];
    assert!(dec2.append(&dangling).is_empty());

    // M-16c: chunk_total == 1 with chunk_index >= 1 must be rejected.
    let mut reasm = LoRaReassemblyBuffer::new();
    let bad_single = LoRaChunkFrame {
        packet_id: 1,
        chunk_index: 1,
        chunk_total: 1,
        is_compressed: false,
        payload: b"hello".to_vec(),
    };
    assert!(reasm.insert(bad_single, 1_000).is_none());

    // M-16d: Oversized chunk on an active assembly must be rejected without destroying it,
    // and oversized new chunks must not evict existing active assemblies.
    for id in 0..LORA_REASSEMBLY_MAX_ASSEMBLIES {
        let c0 = LoRaChunkFrame {
            packet_id: (id + 10) as u32,
            chunk_index: 0,
            chunk_total: 2,
            is_compressed: false,
            payload: vec![0x11; 100],
        };
        assert!(reasm.insert(c0, 1_000 + id as u64).is_none());
    }

    // Oversized single new chunk (packet_id = 999) must NOT evict oldest assembly (id = 10).
    let oversized_new = LoRaChunkFrame {
        packet_id: 999,
        chunk_index: 0,
        chunk_total: 2,
        is_compressed: false,
        payload: vec![0x88; LORA_CHUNK_MAX_ENCODED_PACKET_BYTES + 17],
    };
    assert!(reasm.insert(oversized_new, 1_500).is_none());

    // Oversized second chunk on active assembly (id = 10) must NOT destroy it.
    let spoofed_oversized = LoRaChunkFrame {
        packet_id: 10,
        chunk_index: 1,
        chunk_total: 2,
        is_compressed: false,
        payload: vec![0x99; LORA_CHUNK_MAX_ENCODED_PACKET_BYTES + 10],
    };
    assert!(reasm.insert(spoofed_oversized, 1_505).is_none());

    // Legitimate chunk 1 still completes the preserved oldest assembly (id = 10)!
    let c1 = LoRaChunkFrame {
        packet_id: 10,
        chunk_index: 1,
        chunk_total: 2,
        is_compressed: false,
        payload: vec![0x22; 100],
    };
    let done = reasm
        .insert(c1, 1_510)
        .expect("active assembly must survive");
    assert_eq!(done.len(), 200);
    assert_eq!(&done[..100], &[0x11; 100]);
    assert_eq!(&done[100..], &[0x22; 100]);
}

#[test]
fn cashu_full_wallet_dedup_and_encoder_invariants() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    // M-17(a): duplicate secret across case-variant or distinct keyset IDs on the same mint
    // must be rejected by cashu_decode_full_tokens (both V3 and V4).
    let c_hex = format!("02{}", "11".repeat(32));
    let v3_dup_case = format!(
        r#"{{"token":[{{"mint":"https://mint.example.com","proofs":[{{"id":"009a1f293253e41e","amount":10,"secret":"same-secret","C":"{c_hex}"}},{{"id":"009A1F293253E41E","amount":10,"secret":"same-secret","C":"{c_hex}"}}]}}],"unit":"sat"}}"#
    );
    let v3_tok = format!("cashuA{}", URL_SAFE_NO_PAD.encode(v3_dup_case.as_bytes()));
    assert!(cashu_decode_full_tokens(&v3_tok).is_err());

    let v3_dup_other_ks = format!(
        r#"{{"token":[{{"mint":"https://mint.example.com","proofs":[{{"id":"009a1f293253e41e","amount":10,"secret":"same-secret","C":"{c_hex}"}},{{"id":"00bbbbbbbbbbbbbb","amount":10,"secret":"same-secret","C":"{c_hex}"}}]}}],"unit":"sat"}}"#
    );
    let v3_tok2 = format!(
        "cashuA{}",
        URL_SAFE_NO_PAD.encode(v3_dup_other_ks.as_bytes())
    );
    assert!(cashu_decode_full_tokens(&v3_tok2).is_err());

    // M-17(a) mixed-case hex keyset IDs in V4 merge cleanly into one canonical lowercase group.
    let mut mixed = token(2, false);
    mixed.proofs[0].id = "009A1F293253E41E".into();
    mixed.proofs[1].id = "009a1f293253e41e".into();
    let encoded_v4 = cashu_encode_v4_token(&mixed).unwrap();
    let decoded_v4 = cashu_decode_full_tokens(&encoded_v4).unwrap();
    assert_eq!(decoded_v4[0].proofs.len(), 2);
    assert_eq!(decoded_v4[0].proofs[0].id, "009a1f293253e41e");
    assert_eq!(decoded_v4[0].proofs[1].id, "009a1f293253e41e");

    // M-17(b): V3 and V4 encoders reject invalid unit, duplicate proofs, and aggregate overflow.
    let mut bad_unit = token(1, false);
    bad_unit.unit = "bad unit!".into();
    assert!(cashu_encode_v3_token(&bad_unit).is_err());
    assert!(cashu_encode_v4_token(&bad_unit).is_err());

    let mut dup_proofs = token(2, false);
    dup_proofs.proofs[1].secret = dup_proofs.proofs[0].secret.clone();
    assert!(cashu_encode_v3_token(&dup_proofs).is_err());
    assert!(cashu_encode_v4_token(&dup_proofs).is_err());

    let mut overflow = token(2, false);
    overflow.proofs[0].amount = CASHU_MAX_AMOUNT as u64;
    overflow.proofs[1].amount = 1;
    assert!(cashu_encode_v3_token(&overflow).is_err());
    assert!(cashu_encode_v4_token(&overflow).is_err());

    // M-17(b): cashu_encode_v4_respecting_limit never exceeds CASHU_MAX_TOKEN_LENGTH.
    let mut huge_memo = token(1, false);
    huge_memo.memo = Some("x".repeat(CASHU_MAX_TOKEN_LENGTH));
    assert!(cashu_encode_v4_respecting_limit(&huge_memo, usize::MAX).is_err());
}

#[test]
fn low_severity_wire_edge_cases_l1_through_l6() {
    use bitchat_wire::{
        decode_group_routing, encode_group_roster, gcs, matches_isobmff,
        meshtastic_decode_from_radio_message, parse_reaction, GroupKeySyncRequest, GroupMember,
        GroupMessageEnvelope, VouchAttestation,
    };

    // L-1: Extended 64-bit ftyp box validates largesize (>= 20 && <= data.len()).
    let mut bad_ext_short = vec![0u8; 20];
    bad_ext_short[3] = 1; // extended 64-bit box
    bad_ext_short[4..8].copy_from_slice(b"ftyp");
    bad_ext_short[8..16].copy_from_slice(&16u64.to_be_bytes()); // < 20
    assert!(!matches_isobmff(&bad_ext_short));

    let mut bad_ext_oob = vec![0u8; 20];
    bad_ext_oob[3] = 1;
    bad_ext_oob[4..8].copy_from_slice(b"ftyp");
    bad_ext_oob[8..16].copy_from_slice(&100u64.to_be_bytes()); // > data.len()
    assert!(!matches_isobmff(&bad_ext_oob));

    let mut ok_ext = vec![0u8; 24];
    ok_ext[3] = 1;
    ok_ext[4..8].copy_from_slice(b"ftyp");
    ok_ext[8..16].copy_from_slice(&24u64.to_be_bytes());
    assert!(matches_isobmff(&ok_ext));

    // L-2: FragmentReassembler rejects reassembled RequestSync with inner.ttl != 0 or inner.is_rsr.
    let mut reasm = FragmentReassembler::canonical();
    let bad_sync = BitchatPacket {
        version: 1,
        packet_type: MessageType::RequestSync.as_u8(),
        sender_id: vec![0x11; 8],
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        timestamp: 1_000,
        payload: vec![0x01, 0x02, 0x03],
        signature: None,
        ttl: 3, // illegal for RequestSync
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    let encoded_sync = encode(&bad_sync, false).unwrap();
    let frag = FragmentPayload {
        fragment_id: [0x22; 8],
        index: 0,
        total: 1,
        original_type: MessageType::RequestSync.as_u8(),
        data: encoded_sync,
    };
    let outer = BitchatPacket {
        version: 1,
        packet_type: MessageType::Fragment.as_u8(),
        sender_id: vec![0x11; 8],
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        timestamp: 1_000,
        payload: frag.encode().unwrap(),
        signature: None,
        ttl: 0, // outer ttl is 0, inner ttl is 3
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    assert!(reasm.insert_packet(&outer, 1_000).is_err());

    // L-3: GCS decode stops cleanly when q << p would overflow (sanity check normal decode too).
    let params = gcs::build_filter(&[b"pkt-1", b"pkt-2"], 512, 0.01);
    assert_eq!(
        gcs::decode_to_sorted_set(params.p, params.m, &params.data).len(),
        2
    );

    // L-4: Grapheme-safe 64-byte nickname truncation, GroupMessageEnvelope encode/decode symmetry,
    // and duplicate TLV / routing fingerprint rejection.
    let emoji_nick = format!("{}👨‍👩‍👧‍👦", "a".repeat(60)); // 60 + 25 = 85 bytes
    let member = GroupMember {
        fingerprint: "11".repeat(32),
        signing_key: [0x11; 32],
        nickname: emoji_nick,
        nostr_pubkey_hex: None,
    };
    let roster_bytes = encode_group_roster(&[member]).unwrap();
    let nick_len = roster_bytes[1 + 64] as usize;
    assert_eq!(
        nick_len, 60,
        "must truncate on grapheme boundary, not mid-ZWJ"
    );

    let short_env = GroupMessageEnvelope {
        group_id: [0xAA; 16],
        epoch: 1,
        nonce: [0xBB; 12],
        ciphertext: vec![0u8; 16], // <= 16-byte tag is invalid
        is_silent_telemetry: false,
    };
    assert!(short_env.encode().is_err());

    let valid_env = GroupMessageEnvelope {
        group_id: [0xAA; 16],
        epoch: 1,
        nonce: [0xBB; 12],
        ciphertext: vec![0xCC; 24],
        is_silent_telemetry: false,
    };
    let mut non_silent_marker = valid_env.encode().unwrap();
    // Forward-compat: non-0x01 silent telemetry marker decodes as is_silent_telemetry == false.
    non_silent_marker.extend_from_slice(&[0x05, 0x00, 0x01, 0x02]);
    assert!(
        !GroupMessageEnvelope::decode(&non_silent_marker)
            .unwrap()
            .is_silent_telemetry
    );
    // Duplicate silent telemetry TLV is rejected.
    let mut dup_env_bytes = non_silent_marker;
    dup_env_bytes.extend_from_slice(&[0x05, 0x00, 0x01, 0x01]);
    assert!(GroupMessageEnvelope::decode(&dup_env_bytes).is_none());

    let mut dup_routing = vec![2u8];
    dup_routing.extend_from_slice(&[0x33; 64]);
    dup_routing.extend_from_slice(&[0x33; 64]);
    assert!(decode_group_routing(&dup_routing).is_none());

    let req = GroupKeySyncRequest {
        group_id: [0x44; 16],
        current_epoch: 1,
        observed_epoch: 2,
        requester_fingerprint: "55".repeat(32),
        timestamp_ms: 1_700_000_000_000,
        signature: [0x66; 64],
    };
    let mut dup_req = req.encode().unwrap();
    // Append duplicate current_epoch TLV (tag 0x02, len 4).
    dup_req.extend_from_slice(&[0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x09]);
    assert!(GroupKeySyncRequest::decode(&dup_req).is_none());

    // L-5: Meshtastic protobuf rejects field number 0 and 10th varint byte > 1.
    assert!(meshtastic_decode_from_radio_message(&[0x00, 0x01]).is_none());
    let mut overflow_varint = vec![0x38]; // field 7, wire type 0 (config_complete_id)
    overflow_varint.extend_from_slice(&[0x80; 9]);
    overflow_varint.push(0x02); // 10th byte > 1 overflows u64
    assert!(meshtastic_decode_from_radio_message(&overflow_varint).is_none());

    // L-6: parse_reaction rejects combining-mark byte bomb; VouchAttestation::decode_list bounds entry iterations.
    let combining_bomb = format!("[react:abcd1234:a{}]", "\u{0301}".repeat(200));
    assert!(parse_reaction(&combining_bomb).is_none());

    let good_vouch = VouchAttestation {
        vouchee_fingerprint: [0x01; 32],
        vouchee_signing_key: [0x02; 32],
        timestamp_ms: 1_700_000_000_000,
        signature: [0x03; 64],
    }
    .encode();
    let mut batch = vec![1u8]; // declares count = 1
                               // Entry 0: corrupt 1-byte entry
    batch.extend_from_slice(&1u16.to_be_bytes());
    batch.push(0xFF);
    // Trailing entry 1 (beyond declared count = 1): valid vouch that must NOT be read
    batch.extend_from_slice(&(good_vouch.len() as u16).to_be_bytes());
    batch.extend_from_slice(&good_vouch);
    assert!(VouchAttestation::decode_list(&batch).is_empty());
}
