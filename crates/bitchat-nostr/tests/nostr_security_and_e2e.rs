use bitchat_nostr::{
    create_dm_relay_list_event, create_ephemeral_geohash_event, create_geohash_presence_event,
    create_nip17_self_copy, create_private_message, decode_embedded_bitchat, decrypt_legacy_v2,
    decrypt_private_message, encode_ack_for_nostr, encode_ack_for_nostr_no_recipient,
    encode_pm_for_nostr, encode_pm_for_nostr_no_recipient, encrypt_legacy_v2, generate_keypair,
    nip44_conversation_key, nip44_decrypt, nip44_encrypt, parse_dm_relay_list, pow_mine_event,
    pow_validate_difficulty, EnvelopeFormat, EventKind, NostrError, NostrEvent,
    LEGACY_V2_JITTER_SECONDS, NIP17_DEFAULT_MAX_PAST_SECONDS,
};
use bitchat_wire::{short_peer_id_bytes, NoisePayload, NoisePayloadType, PrivateMessagePacket};

#[test]
fn nip17_and_legacy_v2_roundtrips_and_timestamp_bounds() {
    let alice = generate_keypair().unwrap();
    let bob = generate_keypair().unwrap();
    let now = 1_764_460_800i64;

    // 20 iterations verifying outbound timestamp safety slack (22h inside iOS's 24h lookback)
    for _ in 0..20 {
        let wrap = create_private_message(
            "hello over NIP-17",
            &bob.public_key_hex,
            &alice.private_key_hex,
            EnvelopeFormat::Nip44V2,
            now,
        )
        .unwrap();

        assert!(wrap.verify_signature());
        assert!(wrap.created_at >= now - NIP17_DEFAULT_MAX_PAST_SECONDS);
        assert!(wrap.created_at <= now);

        // Also inspect inner seal created_at directly
        let bob_priv = hex::decode(&bob.private_key_hex).unwrap();
        let wrap_pub = hex::decode(&wrap.pubkey).unwrap();
        let conv = nip44_conversation_key(&bob_priv, &wrap_pub).unwrap();
        let seal = NostrEvent::from_json(&nip44_decrypt(&wrap.content, &conv).unwrap()).unwrap();
        assert!(seal.created_at >= now - NIP17_DEFAULT_MAX_PAST_SECONDS);
        assert!(seal.created_at <= now);

        let dec = decrypt_private_message(&wrap, &bob.private_key_hex).unwrap();
        assert_eq!(dec.content, "hello over NIP-17");
        assert_eq!(dec.sender_pubkey, alice.public_key_hex);
        assert_eq!(dec.timestamp, now);
        assert_eq!(dec.format, EnvelopeFormat::Nip44V2);
        assert_eq!(dec.rumor_id.len(), 64);
    }

    // Legacy v2 roundtrip + ±15 minute jitter check
    for _ in 0..10 {
        let wrap = create_private_message(
            "bitchat1:legacy",
            &bob.public_key_hex,
            &alice.private_key_hex,
            EnvelopeFormat::LegacyV2,
            now,
        )
        .unwrap();
        assert!(wrap.content.starts_with("v2:"));
        assert!(wrap.created_at >= now - LEGACY_V2_JITTER_SECONDS);
        assert!(wrap.created_at <= now + LEGACY_V2_JITTER_SECONDS);

        let dec = decrypt_private_message(&wrap, &bob.private_key_hex).unwrap();
        assert_eq!(dec.content, "bitchat1:legacy");
        assert_eq!(dec.sender_pubkey, alice.public_key_hex);
        assert_eq!(dec.format, EnvelopeFormat::LegacyV2);
    }
}

#[test]
fn security_rejects_forged_seal_signer_downgrade_and_tampering() {
    let claimed_sender = generate_keypair().unwrap();
    let attacker = generate_keypair().unwrap();
    let recipient = generate_keypair().unwrap();
    let now = 1_764_460_800i64;

    let attacker_priv = hex::decode(&attacker.private_key_hex).unwrap();
    let recipient_pub = hex::decode(&recipient.public_key_hex).unwrap();

    // 1. Forged seal signer (seal.pubkey != rumor.pubkey) MUST be rejected
    let forged_rumor = NostrEvent::new(
        &claimed_sender.public_key_hex,
        now,
        EventKind::DirectMessage.as_u32(),
        vec![vec!["p".into(), recipient.public_key_hex.clone()]],
        "forged",
    )
    .with_computed_event_id()
    .unwrap();
    let conv_att = nip44_conversation_key(&attacker_priv, &recipient_pub).unwrap();
    let forged_seal = NostrEvent::new(
        &attacker.public_key_hex,
        now,
        EventKind::Seal.as_u32(),
        vec![],
        nip44_encrypt(&forged_rumor.to_json().unwrap(), &conv_att).unwrap(),
    )
    .sign(&attacker_priv)
    .unwrap();
    let wrap_kp = generate_keypair().unwrap();
    let wrap_priv = hex::decode(&wrap_kp.private_key_hex).unwrap();
    let conv_wrap = nip44_conversation_key(&wrap_priv, &recipient_pub).unwrap();
    let forged_wrap = NostrEvent::new(
        &wrap_kp.public_key_hex,
        now,
        EventKind::GiftWrap.as_u32(),
        vec![vec!["p".into(), recipient.public_key_hex.clone()]],
        nip44_encrypt(&forged_seal.to_json().unwrap(), &conv_wrap).unwrap(),
    )
    .sign(&wrap_priv)
    .unwrap();
    assert!(matches!(
        decrypt_private_message(&forged_wrap, &recipient.private_key_hex),
        Err(NostrError::InvalidEvent(_))
    ));

    // 2. Format confusion / downgrade attack (outer NIP-44 v2 wrapping legacy v2 seal) MUST be rejected
    let valid_rumor = NostrEvent::new(
        &attacker.public_key_hex,
        now,
        EventKind::DirectMessage.as_u32(),
        vec![],
        "mixed",
    )
    .with_computed_event_id()
    .unwrap();
    let legacy_seal = NostrEvent::new(
        &attacker.public_key_hex,
        now,
        EventKind::Seal.as_u32(),
        vec![],
        encrypt_legacy_v2(
            &valid_rumor.to_json().unwrap(),
            &attacker_priv,
            &recipient_pub,
        )
        .unwrap(),
    )
    .sign(&attacker_priv)
    .unwrap();
    let mixed_wrap = NostrEvent::new(
        &wrap_kp.public_key_hex,
        now,
        EventKind::GiftWrap.as_u32(),
        vec![vec!["p".into(), recipient.public_key_hex.clone()]],
        nip44_encrypt(&legacy_seal.to_json().unwrap(), &conv_wrap).unwrap(),
    )
    .sign(&wrap_priv)
    .unwrap();
    assert_eq!(
        decrypt_private_message(&mixed_wrap, &recipient.private_key_hex),
        Err(NostrError::InvalidCiphertext)
    );

    // 3. Seal carrying non-empty tags MUST be rejected
    let tagged_seal = NostrEvent::new(
        &attacker.public_key_hex,
        now,
        EventKind::Seal.as_u32(),
        vec![vec!["p".into(), recipient.public_key_hex.clone()]],
        nip44_encrypt(&valid_rumor.to_json().unwrap(), &conv_att).unwrap(),
    )
    .sign(&attacker_priv)
    .unwrap();
    let tagged_wrap = NostrEvent::new(
        &wrap_kp.public_key_hex,
        now,
        EventKind::GiftWrap.as_u32(),
        vec![vec!["p".into(), recipient.public_key_hex.clone()]],
        nip44_encrypt(&tagged_seal.to_json().unwrap(), &conv_wrap).unwrap(),
    )
    .sign(&wrap_priv)
    .unwrap();
    assert!(matches!(
        decrypt_private_message(&tagged_wrap, &recipient.private_key_hex),
        Err(NostrError::InvalidEvent(_))
    ));

    // 4. Signed rumor MUST be rejected
    let signed_rumor = valid_rumor.sign(&attacker_priv).unwrap();
    let signed_rumor_seal = NostrEvent::new(
        &attacker.public_key_hex,
        now,
        EventKind::Seal.as_u32(),
        vec![],
        nip44_encrypt(&signed_rumor.to_json().unwrap(), &conv_att).unwrap(),
    )
    .sign(&attacker_priv)
    .unwrap();
    let signed_rumor_wrap = NostrEvent::new(
        &wrap_kp.public_key_hex,
        now,
        EventKind::GiftWrap.as_u32(),
        vec![vec!["p".into(), recipient.public_key_hex.clone()]],
        nip44_encrypt(&signed_rumor_seal.to_json().unwrap(), &conv_wrap).unwrap(),
    )
    .sign(&wrap_priv)
    .unwrap();
    assert!(matches!(
        decrypt_private_message(&signed_rumor_wrap, &recipient.private_key_hex),
        Err(NostrError::InvalidEvent(_))
    ));

    // 5. Wrong recipient key MUST be rejected
    let valid_wrap = create_private_message(
        "secret",
        &recipient.public_key_hex,
        &attacker.private_key_hex,
        EnvelopeFormat::Nip44V2,
        now,
    )
    .unwrap();
    assert!(decrypt_private_message(&valid_wrap, &claimed_sender.private_key_hex).is_err());

    // 6. Uppercase event ID/pubkey/sig rejected by verify_signature
    let mut upper = valid_wrap.clone();
    upper.id = upper.id.to_uppercase();
    assert!(!upper.verify_signature());

    // 7. Tampered NIP-44 ciphertext fails MAC check
    let ct = nip44_encrypt("hello", &conv_att).unwrap();
    let mut bytes = ct.into_bytes();
    let last = bytes.len() - 2;
    bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(bytes).unwrap();
    assert!(nip44_decrypt(&tampered, &conv_att).is_err());

    // 8. Tampered legacy v2 ciphertext fails AEAD check
    let lct = encrypt_legacy_v2("hello", &attacker_priv, &recipient_pub).unwrap();
    let mut lbytes = lct.into_bytes();
    let li = lbytes.len() - 2;
    lbytes[li] = if lbytes[li] == b'A' { b'B' } else { b'A' };
    let ltamp = String::from_utf8(lbytes).unwrap();
    let rec_priv = hex::decode(&recipient.private_key_hex).unwrap();
    let att_pub = hex::decode(&attacker.public_key_hex).unwrap();
    assert!(decrypt_legacy_v2(&ltamp, &rec_priv, &att_pub).is_err());
}

#[test]
fn embedded_bitchat1_unlinkability_and_routing_contracts() {
    // 1. Geohash (recipient-less) PMs always use fresh random 8-byte sender IDs
    let first = encode_pm_for_nostr_no_recipient("hi", "m1", 1_764_460_800_000, false).unwrap();
    let second = encode_pm_for_nostr_no_recipient("hi", "m1", 1_764_460_800_000, false).unwrap();
    let p1 = decode_embedded_bitchat(&first).unwrap();
    let p2 = decode_embedded_bitchat(&second).unwrap();
    assert_eq!(p1.sender_id.len(), 8);
    assert_ne!(p1.sender_id, p2.sender_id);
    assert!(p1.recipient_id.is_none());

    let noise = NoisePayload::decode(&p1.payload).unwrap();
    assert_eq!(noise.payload_type, NoisePayloadType::PrivateMessage);
    let pm = PrivateMessagePacket::decode(&noise.data).unwrap();
    assert_eq!(pm.message_id, "m1");
    assert_eq!(pm.content, "hi");

    // 2. Geohash acks also use fresh random 8-byte sender IDs
    for ack_type in [NoisePayloadType::Delivered, NoisePayloadType::ReadReceipt] {
        let a1 = encode_ack_for_nostr_no_recipient(ack_type, "m1", 1_764_460_801_000).unwrap();
        let a2 = encode_ack_for_nostr_no_recipient(ack_type, "m1", 1_764_460_801_000).unwrap();
        let dp1 = decode_embedded_bitchat(&a1).unwrap();
        let dp2 = decode_embedded_bitchat(&a2).unwrap();
        assert_ne!(dp1.sender_id, dp2.sender_id);
        assert!(dp1.recipient_id.is_none());
        let np = NoisePayload::decode(&dp1.payload).unwrap();
        assert_eq!(np.payload_type, ack_type);
        assert_eq!(np.data, b"m1");
    }

    // 3. Directed favorites PM preserves sender ID and hashes 32-byte Noise pubkey to 8-byte short ID
    let full_noise_pk = [0xab; 32];
    let directed = encode_pm_for_nostr(
        "meet at 9",
        "m2",
        &hex::encode(full_noise_pk),
        "0011223344556677",
        1_764_460_802_000,
        false,
    )
    .unwrap();
    let dp = decode_embedded_bitchat(&directed).unwrap();
    assert_eq!(hex::encode(&dp.sender_id), "0011223344556677");
    assert_eq!(
        dp.recipient_id.as_deref(),
        Some(short_peer_id_bytes(&full_noise_pk).as_slice())
    );
}

#[test]
fn e2e_nostr_relay_dm_acks_self_copy_relay_list_and_geohash_pow() {
    let alice = generate_keypair().unwrap();
    let bob = generate_keypair().unwrap();
    let now = 1_764_460_800i64;

    // 1. Bob publishes a kind-10050 DM relay list; Alice verifies & parses it.
    let relay_list_evt = create_dm_relay_list_event(
        &[
            "wss://relay.damus.io/".into(),
            "https://nos.lol:443".into(),
            "ws://insecure.example.com".into(), // filtered out
            "wss://127.0.0.1".into(),           // filtered out
        ],
        &bob.private_key_hex,
        now,
    )
    .unwrap();
    assert_eq!(
        parse_dm_relay_list(&relay_list_evt),
        vec!["wss://relay.damus.io", "wss://nos.lol"]
    );

    // 2. Alice sends a directed bitchat1: DM to Bob over legacy v2 AND a NIP-17 self-copy to her own linked device.
    let embedded_dm = encode_pm_for_nostr(
        "bridge online at u4pru",
        "msg-e2e-42",
        "8899aabbccddeeff",
        "0011223344556677",
        (now as u64) * 1000,
        false,
    )
    .unwrap();

    let gift_wrap_for_bob = create_private_message(
        &embedded_dm,
        &bob.public_key_hex,
        &alice.private_key_hex,
        EnvelopeFormat::LegacyV2,
        now,
    )
    .unwrap();

    let self_copy = create_nip17_self_copy(
        &embedded_dm,
        &bob.public_key_hex,
        &alice.private_key_hex,
        Some("msg-e2e-42"),
        now,
    )
    .unwrap();

    // 3. Alice's linked device decrypts the self-copy and resolves Bob as the peer + original message ID.
    let linked_dec = decrypt_private_message(&self_copy, &alice.private_key_hex).unwrap();
    assert_eq!(linked_dec.sender_pubkey, alice.public_key_hex);
    assert_eq!(
        linked_dec
            .first_peer_recipient_pubkey(&alice.public_key_hex)
            .as_deref(),
        Some(bob.public_key_hex.as_str())
    );
    assert_eq!(
        linked_dec.original_message_id().as_deref(),
        Some("msg-e2e-42")
    );

    // 4. Bob decrypts Alice's DM, extracts the PrivateMessagePacket, and replies with a NIP-17 Delivered ack.
    let bob_dec = decrypt_private_message(&gift_wrap_for_bob, &bob.private_key_hex).unwrap();
    assert_eq!(bob_dec.sender_pubkey, alice.public_key_hex);
    let rx_pkt = decode_embedded_bitchat(&bob_dec.content).unwrap();
    let rx_noise = NoisePayload::decode(&rx_pkt.payload).unwrap();
    let rx_pm = PrivateMessagePacket::decode(&rx_noise.data).unwrap();
    assert_eq!(rx_pm.message_id, "msg-e2e-42");
    assert_eq!(rx_pm.content, "bridge online at u4pru");

    let ack_str = encode_ack_for_nostr(
        NoisePayloadType::Delivered,
        &rx_pm.message_id,
        "0011223344556677",
        "8899aabbccddeeff",
        (now as u64 + 1) * 1000,
    )
    .unwrap();
    let ack_wrap = create_private_message(
        &ack_str,
        &alice.public_key_hex,
        &bob.private_key_hex,
        EnvelopeFormat::Nip44V2,
        now + 1,
    )
    .unwrap();
    let alice_ack = decrypt_private_message(&ack_wrap, &alice.private_key_hex).unwrap();
    assert_eq!(alice_ack.sender_pubkey, bob.public_key_hex);
    let ack_pkt = decode_embedded_bitchat(&alice_ack.content).unwrap();
    let ack_noise = NoisePayload::decode(&ack_pkt.payload).unwrap();
    assert_eq!(ack_noise.payload_type, NoisePayloadType::Delivered);
    assert_eq!(ack_noise.data, b"msg-e2e-42");

    // 5. Geohash ephemeral event with NIP-13 PoW + geohash presence heartbeat
    let geo_evt = create_ephemeral_geohash_event(
        "anyone near north gate?",
        "u4pru",
        &alice.private_key_hex,
        Some("alice"),
        false,
        now,
    )
    .unwrap();
    assert!(geo_evt.verify_signature());
    let mined_geo = pow_mine_event(&geo_evt, 8, 0, 50_000)
        .unwrap()
        .unwrap()
        .sign(&hex::decode(&alice.private_key_hex).unwrap())
        .unwrap();
    assert!(mined_geo.verify_signature());
    assert!(pow_validate_difficulty(&mined_geo, 8));

    let presence = create_geohash_presence_event("u4pru", &bob.private_key_hex, now).unwrap();
    assert_eq!(presence.kind, EventKind::GeohashPresence.as_u32());
    assert_eq!(presence.content, "");
    assert_eq!(
        presence.tags,
        vec![vec!["g".to_string(), "u4pru".to_string()]]
    );
    assert!(presence.verify_signature());
}
