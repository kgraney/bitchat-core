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
