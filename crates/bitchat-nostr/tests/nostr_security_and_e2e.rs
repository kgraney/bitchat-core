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
fn legacy_v2_never_produces_an_envelope_its_recipient_refuses() {
    let alice = generate_keypair().unwrap();
    let bob = generate_keypair().unwrap();
    let key = |h: &str| hex::decode(h).unwrap();
    let encrypt = |len: usize| {
        encrypt_legacy_v2(
            &"x".repeat(len),
            &key(&alice.private_key_hex),
            &key(&bob.public_key_hex),
        )
    };
    // 87,472 characters: "v2:" + base64url of a 24-byte nonce, the text, and a 16-byte tag.
    let largest = (87_472 - 3) * 3 / 4 - 40;
    let envelope = encrypt(largest).unwrap();
    let opened = decrypt_legacy_v2(
        &envelope,
        &key(&bob.private_key_hex),
        &key(&alice.public_key_hex),
    );
    assert_eq!(opened.unwrap().len(), largest);
    assert_eq!(
        encrypt(largest + 1),
        Err(NostrError::InvalidPlaintextLength)
    );
}

#[test]
fn nip17_and_legacy_v2_roundtrips_and_timestamp_bounds() {
    let alice = generate_keypair().unwrap();
    let bob = generate_keypair().unwrap();
    let now = 1_764_460_800i64;

    // 20 iterations verifying outbound timestamp safety slack (at most NIP17_DEFAULT_MAX_PAST_SECONDS)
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

#[test]
fn nostr_keys_schnorr_bech32_tag_limits_nip17_ssrf_and_geohash_gaps() {
    use bitchat_nostr::{
        bech32_decode, bech32_encode, decode_npub, decode_nsec, encode_npub, encode_nsec,
        geohash_decode_center, geohash_neighbors, is_gift_wrap_addressed_to,
        is_likely_nip44_v2_payload, is_valid_private_key, is_valid_private_key_hex,
        normalize_relay_url, sign_schnorr, verify_schnorr, MAX_EVENT_TAGS, MAX_EVENT_TAG_VALUES,
        MAX_EVENT_TAG_VALUE_BYTES,
    };

    // 1. Key validation & BIP-340 Schnorr negative verification
    let alice = generate_keypair().unwrap();
    let bob = generate_keypair().unwrap();
    let alice_priv = hex::decode(&alice.private_key_hex).unwrap();
    let alice_pub = hex::decode(&alice.public_key_hex).unwrap();
    let bob_pub = hex::decode(&bob.public_key_hex).unwrap();

    assert!(is_valid_private_key(&alice_priv));
    assert!(is_valid_private_key_hex(&alice.private_key_hex));
    assert!(!is_valid_private_key(&[0u8; 32]));
    assert!(!is_valid_private_key(&[0xff; 32]));
    assert!(!is_valid_private_key(&[1u8; 31]));
    assert!(!is_valid_private_key_hex(
        "0000000000000000000000000000000000000000000000000000000000000000"
    ));
    assert!(!is_valid_private_key_hex("not-hex"));

    let alice_pub_arr: [u8; 32] = alice_pub.as_slice().try_into().unwrap();
    let bob_pub_arr: [u8; 32] = bob_pub.as_slice().try_into().unwrap();
    let digest = [0x42u8; 32];
    let sig = sign_schnorr(&alice_priv, &digest).unwrap();
    assert!(verify_schnorr(&alice_pub_arr, &digest, &sig));
    assert!(!verify_schnorr(&bob_pub_arr, &digest, &sig));
    let mut bad_digest = digest;
    bad_digest[0] ^= 1;
    assert!(!verify_schnorr(&alice_pub_arr, &bad_digest, &sig));
    let mut bad_sig = sig;
    bad_sig[0] ^= 0x80;
    assert!(!verify_schnorr(&alice_pub_arr, &digest, &bad_sig));
    assert!(!verify_schnorr(&[0xff; 32], &digest, &sig));

    // 2. Bech32 checksum tampering & HRP mismatch rejection
    let npub = encode_npub(&alice_pub).unwrap();
    let nsec = encode_nsec(&alice_priv).unwrap();
    assert_eq!(decode_npub(&npub).unwrap().as_slice(), alice_pub.as_slice());
    assert_eq!(
        decode_nsec(&nsec).unwrap().as_slice(),
        alice_priv.as_slice()
    );
    assert!(decode_npub(&nsec).is_err());
    assert!(decode_nsec(&npub).is_err());
    // Flip final checksum character -> must fail verify_checksum
    let mut bad_npub = npub.into_bytes();
    let last = bad_npub.len() - 1;
    bad_npub[last] = if bad_npub[last] == b'q' { b'p' } else { b'q' };
    assert!(decode_npub(&String::from_utf8(bad_npub).unwrap()).is_err());
    assert!(bech32_encode("", &[1, 2, 3]).is_err());
    assert!(bech32_decode("1abc").is_err());

    // 3. NostrEvent inbound tag DoS bounds (exact limits + +1 rejection) & verify_signature negative paths
    let ok_tags: Vec<Vec<String>> = (0..MAX_EVENT_TAGS)
        .map(|i| vec!["t".into(), format!("{i}")])
        .collect();
    assert!(NostrEvent::is_within_inbound_tag_limits(&ok_tags));
    let mut too_many_tags = ok_tags;
    too_many_tags.push(vec!["t".into(), "overflow".into()]);
    assert!(!NostrEvent::is_within_inbound_tag_limits(&too_many_tags));

    let ok_vals = vec![vec!["x".to_string(); MAX_EVENT_TAG_VALUES]];
    assert!(NostrEvent::is_within_inbound_tag_limits(&ok_vals));
    let too_many_vals = vec![vec!["x".to_string(); MAX_EVENT_TAG_VALUES + 1]];
    assert!(!NostrEvent::is_within_inbound_tag_limits(&too_many_vals));

    let ok_bytes = vec![vec!["p".into(), "a".repeat(MAX_EVENT_TAG_VALUE_BYTES)]];
    assert!(NostrEvent::is_within_inbound_tag_limits(&ok_bytes));
    let too_big_val = vec![vec!["p".into(), "a".repeat(MAX_EVENT_TAG_VALUE_BYTES + 1)]];
    assert!(!NostrEvent::is_within_inbound_tag_limits(&too_big_val));

    // from_json enforces inbound tag limits
    let bad_evt = NostrEvent::new(&alice.public_key_hex, 1_764_460_800, 1, too_many_tags, "hi");
    assert!(matches!(
        NostrEvent::from_json(&bad_evt.to_json().unwrap()),
        Err(NostrError::InvalidEvent(_))
    ));

    // Deterministic sign_with_aux + verify_signature negative cases
    let base_evt = NostrEvent::new(&alice.public_key_hex, 1_764_460_800, 1, vec![], "det");
    let s1 = base_evt.sign_with_aux(&alice_priv, &[0x77; 32]).unwrap();
    let s2 = base_evt.sign_with_aux(&alice_priv, &[0x77; 32]).unwrap();
    assert_eq!(s1, s2);
    assert!(s1.verify_signature());
    assert!(!base_evt.verify_signature()); // missing sig
    let mut bad = s1.clone();
    bad.pubkey = bad.pubkey.to_uppercase();
    assert!(!bad.verify_signature());
    let mut bad = s1.clone();
    bad.sig = Some(bad.sig.unwrap().to_uppercase());
    assert!(!bad.verify_signature());
    let mut bad = s1.clone();
    bad.id.pop();
    assert!(!bad.verify_signature());
    let mut bad = s1.clone();
    bad.pubkey.pop();
    assert!(!bad.verify_signature());
    let mut bad = s1.clone();
    bad.sig = Some("aa".repeat(63));
    assert!(!bad.verify_signature());
    let mut bad = s1.clone();
    bad.content = "mutated".into();
    assert!(!bad.verify_signature());
    let mut bad = s1.clone();
    let mut raw_sig = hex::decode(bad.sig.unwrap()).unwrap();
    raw_sig[0] ^= 0x01;
    bad.sig = Some(hex::encode(raw_sig));
    assert!(!bad.verify_signature());

    // 4. NIP-44 payload detector & NIP-17 gift-wrap addressing / inner rumor p-tag checks
    let conv = nip44_conversation_key(&alice_priv, &bob_pub).unwrap();
    let nip44_ct = nip44_encrypt("hello nip44", &conv).unwrap();
    assert!(is_likely_nip44_v2_payload(&nip44_ct));
    assert!(!is_likely_nip44_v2_payload("v2:abc"));
    assert!(!is_likely_nip44_v2_payload(""));
    assert!(!is_likely_nip44_v2_payload("short"));

    let now = 1_764_460_800i64;
    let wrap_to_bob = create_private_message(
        "for bob",
        &bob.public_key_hex,
        &alice.private_key_hex,
        EnvelopeFormat::Nip44V2,
        now,
    )
    .unwrap();
    assert!(is_gift_wrap_addressed_to(&wrap_to_bob, &bob.public_key_hex));
    assert!(!is_gift_wrap_addressed_to(
        &wrap_to_bob,
        &alice.public_key_hex
    ));

    // Craft a NIP-17 gift-wrap whose inner rumor has a `p`-tag addressing someone else -> MUST fail!
    let carol = generate_keypair().unwrap();
    let wrap_ephemeral = generate_keypair().unwrap();
    let wrap_priv = hex::decode(&wrap_ephemeral.private_key_hex).unwrap();
    let conv_wrap = nip44_conversation_key(&wrap_priv, &bob_pub).unwrap();
    for bad_tags in [
        vec![vec!["t".into(), "no-p-tag".into()]],
        vec![vec!["p".into(), carol.public_key_hex.clone()]],
    ] {
        let bad_rumor = NostrEvent::new(
            &alice.public_key_hex,
            now,
            EventKind::DirectMessage.as_u32(),
            bad_tags,
            "invalid nip17 tags",
        )
        .with_computed_event_id()
        .unwrap();
        let bad_seal = NostrEvent::new(
            &alice.public_key_hex,
            now,
            EventKind::Seal.as_u32(),
            vec![],
            nip44_encrypt(&bad_rumor.to_json().unwrap(), &conv).unwrap(),
        )
        .sign(&alice_priv)
        .unwrap();
        let bad_nip17_wrap = NostrEvent::new(
            &wrap_ephemeral.public_key_hex,
            now,
            EventKind::GiftWrap.as_u32(),
            vec![vec!["p".into(), bob.public_key_hex.clone()]],
            nip44_encrypt(&bad_seal.to_json().unwrap(), &conv_wrap).unwrap(),
        )
        .sign(&wrap_priv)
        .unwrap();
        assert!(matches!(
            decrypt_private_message(&bad_nip17_wrap, &bob.private_key_hex),
            Err(NostrError::InvalidEvent(_))
        ));
    }

    // 5. Relay URL normalization & SSRF hardening (IPv4, IPv6, CGNAT, onion, schemes, ports)
    assert_eq!(
        normalize_relay_url("  relay.damus.io  ", Some("wss")).as_deref(),
        Some("wss://relay.damus.io")
    );
    assert_eq!(
        normalize_relay_url("https://RELAY.DAMUS.IO:443/#frag", None).as_deref(),
        Some("wss://relay.damus.io")
    );
    assert_eq!(
        normalize_relay_url("http://exampleabcdefg.onion:80/", None).as_deref(),
        Some("ws://exampleabcdefg.onion")
    );
    assert_eq!(
        normalize_relay_url("wss://8.8.8.8", None).as_deref(),
        Some("wss://8.8.8.8")
    );
    assert_eq!(
        normalize_relay_url("wss://100.63.0.1", None).as_deref(),
        Some("wss://100.63.0.1")
    );
    assert_eq!(
        normalize_relay_url("wss://100.128.0.1", None).as_deref(),
        Some("wss://100.128.0.1")
    );
    assert_eq!(
        normalize_relay_url("wss://[2606:4700:4700::1111]", None).as_deref(),
        Some("wss://[2606:4700:4700::1111]")
    );
    assert_eq!(
        normalize_relay_url("wss://[::ffff:8.8.8.8]", None).as_deref(),
        Some("wss://[::ffff:808:808]")
    );

    let rejected_relays = [
        "",
        "   ",
        &format!("wss://{}.com", "a".repeat(1025)),
        "relay.damus.io", // no scheme & default_scheme = None
        "wss://user:pass@relay.damus.io",
        "wss://relay.damus.io?token=1",
        "ws://relay.damus.io", // cleartext non-onion
        "ftp://relay.damus.io",
        "wss://localhost",
        "wss://sub.localhost",
        "wss://printer.local",
        "wss://127.0.0.1",
        "wss://10.0.0.1",
        "wss://172.16.0.1",
        "wss://192.168.1.1",
        "wss://169.254.1.1",
        "wss://0.0.0.0",
        "wss://224.0.0.1",
        "wss://100.64.0.1",      // CGNAT low bound
        "wss://100.127.255.254", // CGNAT high bound
        "wss://[::1]",           // IPv6 loopback
        "wss://[::]",            // IPv6 unspecified
        "wss://[ff02::1]",       // IPv6 multicast
        "wss://[fc00::1]",       // IPv6 ULA
        "wss://[fd12::1]",       // IPv6 ULA
        "wss://[fe80::1]",       // IPv6 link-local
        "wss://[::ffff:127.0.0.1]",
        "wss://[::ffff:10.0.0.1]",
    ];
    for bad_url in rejected_relays {
        assert_eq!(
            normalize_relay_url(bad_url, None),
            None,
            "expected relay URL to be rejected: {bad_url}"
        );
    }

    // 6. Geohash neighbors cover all 8 compass quadrants around center
    let center = geohash_decode_center("u4pru");
    let nbrs = geohash_neighbors("u4pru");
    assert_eq!(nbrs.len(), 8);
    let mut dirs = std::collections::HashSet::new();
    for n in &nbrs {
        assert_eq!(n.len(), 5);
        assert_ne!(n, "u4pru");
        let nc = geohash_decode_center(n);
        let dlat = (nc.lat - center.lat).round() as i32;
        let _ = dlat;
        let sy = if (nc.lat - center.lat).abs() < 1e-6 {
            0
        } else if nc.lat > center.lat {
            1
        } else {
            -1
        };
        let sx = if (nc.lon - center.lon).abs() < 1e-6 {
            0
        } else if nc.lon > center.lon {
            1
        } else {
            -1
        };
        dirs.insert((sy, sx));
    }
    assert_eq!(
        dirs.len(),
        8,
        "neighbors must span all 8 compass directions: {dirs:?}"
    );
    assert!(geohash_neighbors("").is_empty());
    assert!(geohash_neighbors("invalid!").is_empty());
}

#[test]
fn ios_audit_nostr_regression_suite() {
    use bitchat_nostr::{
        ecdh_compressed_from_sec1, geohash_encode, is_likely_nip44_v2_payload, normalize_relay_url,
        pow_validate_difficulty, MAX_EVENT_TAGS, MAX_EVENT_TAG_VALUES, MAX_EVENT_TAG_VALUE_BYTES,
        NIP17_DEFAULT_MAX_PAST_SECONDS,
    };

    // 1. Tag DoS limits match iOS TransportConfig (64 / 16 / 1024) & NIP-59 window is 48h
    assert_eq!(MAX_EVENT_TAGS, 64);
    assert_eq!(MAX_EVENT_TAG_VALUES, 16);
    assert_eq!(MAX_EVENT_TAG_VALUE_BYTES, 1_024);
    assert_eq!(NIP17_DEFAULT_MAX_PAST_SECONDS, 172_800);

    // 2. NostrEvent::from_json accepts `"id": null` for unsigned NIP-17 rumors & enforces 256 KiB cap
    let alice = generate_keypair().unwrap();
    let bob = generate_keypair().unwrap();
    let null_id_json = format!(
        r#"{{"id":null,"pubkey":"{}","created_at":1764460800,"kind":14,"tags":[],"content":"hi"}}"#,
        alice.public_key_hex
    );
    let parsed = NostrEvent::from_json(&null_id_json).expect("must accept null id on rumor");
    assert_eq!(parsed.id, "");
    let oversized_json = format!(
        r#"{{"id":"","pubkey":"{}","created_at":1764460800,"kind":1,"tags":[],"content":"{}"}}"#,
        alice.public_key_hex,
        "a".repeat(256 * 1024 + 10)
    );
    assert!(NostrEvent::from_json(&oversized_json).is_err());

    // 3. NIP-17 decrypt accepts rumor with `"id": null` inside seal, and rejects uppercase `rumor.pubkey`
    let now = 1_764_460_800i64;
    let alice_priv = hex::decode(&alice.private_key_hex).unwrap();
    let bob_pub = hex::decode(&bob.public_key_hex).unwrap();
    let conv_ab = nip44_conversation_key(&alice_priv, &bob_pub).unwrap();
    let wrap_kp = generate_keypair().unwrap();
    let wrap_priv = hex::decode(&wrap_kp.private_key_hex).unwrap();
    let conv_wrap = nip44_conversation_key(&wrap_priv, &bob_pub).unwrap();

    let null_rumor_json = format!(
        r#"{{"id":null,"pubkey":"{}","created_at":{},"kind":14,"tags":[["p","{}"]],"content":"null id rumor"}}"#,
        alice.public_key_hex, now, bob.public_key_hex
    );
    let null_seal = NostrEvent::new(
        &alice.public_key_hex,
        now,
        EventKind::Seal.as_u32(),
        vec![],
        nip44_encrypt(&null_rumor_json, &conv_ab).unwrap(),
    )
    .sign(&alice_priv)
    .unwrap();
    let null_wrap = NostrEvent::new(
        &wrap_kp.public_key_hex,
        now,
        EventKind::GiftWrap.as_u32(),
        vec![vec!["p".into(), bob.public_key_hex.clone()]],
        nip44_encrypt(&null_seal.to_json().unwrap(), &conv_wrap).unwrap(),
    )
    .sign(&wrap_priv)
    .unwrap();
    let dec_null = decrypt_private_message(&null_wrap, &bob.private_key_hex).unwrap();
    assert_eq!(dec_null.content, "null id rumor");
    assert_eq!(dec_null.rumor_id.len(), 64);

    // Uppercase rumor.pubkey MUST be rejected (prevents non-canonical rumor_id dedup split)
    let upper_rumor = NostrEvent::new(
        alice.public_key_hex.to_uppercase(),
        now,
        EventKind::DirectMessage.as_u32(),
        vec![vec!["p".into(), bob.public_key_hex.clone()]],
        "uppercase pubkey",
    );
    let upper_seal = NostrEvent::new(
        &alice.public_key_hex,
        now,
        EventKind::Seal.as_u32(),
        vec![],
        nip44_encrypt(&upper_rumor.to_json().unwrap(), &conv_ab).unwrap(),
    )
    .sign(&alice_priv)
    .unwrap();
    let upper_wrap = NostrEvent::new(
        &wrap_kp.public_key_hex,
        now,
        EventKind::GiftWrap.as_u32(),
        vec![vec!["p".into(), bob.public_key_hex.clone()]],
        nip44_encrypt(&upper_seal.to_json().unwrap(), &conv_wrap).unwrap(),
    )
    .sign(&wrap_priv)
    .unwrap();
    assert!(matches!(
        decrypt_private_message(&upper_wrap, &bob.private_key_hex),
        Err(NostrError::InvalidEvent(_))
    ));

    // 4. is_likely_nip44_v2_payload checks second base64 character ('g'..='v')
    assert!(!is_likely_nip44_v2_payload(&format!(
        "AA{}",
        "A".repeat(130)
    )));
    assert!(!is_likely_nip44_v2_payload(&format!(
        "Aw{}",
        "A".repeat(130)
    )));
    assert!(is_likely_nip44_v2_payload(&format!(
        "Ag{}",
        "A".repeat(130)
    )));

    // 5. Complete SSRF relay URL hardening regressions
    let ssrf_bypasses = [
        "wss://localhost.",
        "wss://sub.localhost.",
        "wss://printer.local.",
        "ws://.onion",
        "wss://.onion",
        "ws://foo..onion",
        "wss://intranet",
        "wss://metadata",
        "wss://router",
        "wss://foo.internal",
        "wss://home.arpa",
        "wss://foo.home.arpa",
        "wss://0.0.0.1",
        "wss://240.0.0.1",
        "wss://192.0.0.1",
        "wss://192.0.2.1",
        "wss://198.18.0.1",
        "wss://198.51.100.1",
        "wss://203.0.113.1",
        "wss://[::127.0.0.1]",
        "wss://[::10.0.0.1]",
        "wss://[::ffff:0:127.0.0.1]",
        "wss://[64:ff9b::169.254.169.254]",
        "wss://[64:ff9b:1::1]",
        "wss://[2002:7f00:1::1]",
        "wss://[fec0::1]",
        "wss://[100::1]",
        "wss://[2001::1]",
        "wss://[2001:2::1]",
        "wss://[2001:10::1]",
        "wss://[2001:20::1]",
        "wss://[2001:db8::1]",
        "wss://[3fff:fff::1]",
        "wss://[4000::1]",
        "wss://[1000::1]",
        "wss://[5f00::1]",
        "wss://relay%2edamus.io",
        "wss://@relay.damus.io",
    ];
    for bad in ssrf_bypasses {
        assert_eq!(
            normalize_relay_url(bad, None),
            None,
            "SSRF bypass must be rejected: {bad}"
        );
    }
    // Valid trailing-dot onion normalizes cleanly
    assert_eq!(
        normalize_relay_url("ws://abc123def456.onion.", None).as_deref(),
        Some("ws://abc123def456.onion")
    );

    // 6. NIP-13 PoW: uncommitted/malformed nonce, failed target commitment, and multi-nonce ordering
    let mut evt = NostrEvent::new(&alice.public_key_hex, now, 1, vec![], "pow");
    evt.id = format!("0000{}", "f".repeat(60)); // 16 leading zero bits
                                                // Uncommitted nonce (missing 3rd element) MUST fail
    evt.tags = vec![vec!["nonce".into(), "123".into()]];
    assert!(!pow_validate_difficulty(&evt, 8));
    // Malformed 3rd element MUST fail even if a later tag is valid
    evt.tags = vec![
        vec!["nonce".into(), "123".into(), "bad".into()],
        vec!["nonce".into(), "456".into(), "16".into()],
    ];
    assert!(!pow_validate_difficulty(&evt, 8));
    // Committed 20 bits but only achieved 16 bits MUST fail even for minimum_difficulty = 8
    evt.tags = vec![vec!["nonce".into(), "123".into(), "20".into()]];
    assert!(!pow_validate_difficulty(&evt, 8));
    // Committed 16 bits and achieved 16 bits passes for minimum_difficulty = 8 and 16
    evt.tags = vec![vec!["nonce".into(), "123".into(), "16".into()]];
    assert!(pow_validate_difficulty(&evt, 8));
    assert!(pow_validate_difficulty(&evt, 16));
    assert!(!pow_validate_difficulty(&evt, 17));

    // 7. ecdh_compressed_from_sec1 rejects 65-byte uncompressed SEC1 points; geohash precision capped
    let uncompressed = vec![0x04u8; 65];
    assert!(ecdh_compressed_from_sec1(&alice_priv, &uncompressed).is_err());
    assert_eq!(geohash_encode(57.64911, 10.40744, 10_000).len(), 32);
    assert_eq!(geohash_encode(f64::NAN, f64::NAN, 5), "zzzzz");
}
