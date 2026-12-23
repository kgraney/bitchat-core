use bitchat_nostr::{
    create_bitchat_private_message, create_nip17_private_message_with_self_copy,
    create_private_message_configured, decode_embedded_bitchat,
    decrypt_private_message_with_options, encode_group_payload_for_nostr, generate_keypair,
    geodm_conversation_key, nip17_fallback_message_id, EnvelopeFormat, PrivateMessageOptions,
    TimestampRandomization, ANDROID_NIP17_MAX_PAST_SECONDS, MAX_LEGACY_V2_CIPHERTEXT_BYTES,
    MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
};
use bitchat_wire::MessageType;

#[test]
fn single_rumor_nip17_pair_shares_identical_rumor_id_and_respects_22h_backdate() {
    let alice = generate_keypair().unwrap();
    let bob = generate_keypair().unwrap();
    let now = 1_764_460_800i64;

    let pair = create_nip17_private_message_with_self_copy(
        "hello dual-wrapped NIP-17",
        &bob.public_key_hex,
        &alice.private_key_hex,
        &[],
        now,
        now,
        ANDROID_NIP17_MAX_PAST_SECONDS,
    )
    .unwrap();

    assert_eq!(pair.rumor_id.len(), 64);
    assert_ne!(pair.to_recipient.id, pair.self_copy.id);
    assert!(pair.to_recipient.created_at <= now);
    assert!(pair.to_recipient.created_at >= now - ANDROID_NIP17_MAX_PAST_SECONDS);
    assert!(pair.self_copy.created_at <= now);
    assert!(pair.self_copy.created_at >= now - ANDROID_NIP17_MAX_PAST_SECONDS);

    let dec_bob = decrypt_private_message_with_options(
        &pair.to_recipient,
        &bob.private_key_hex,
        MAX_LEGACY_V2_CIPHERTEXT_BYTES,
        true,
    )
    .unwrap();
    let dec_alice = decrypt_private_message_with_options(
        &pair.self_copy,
        &alice.private_key_hex,
        MAX_LEGACY_V2_CIPHERTEXT_BYTES,
        true,
    )
    .unwrap();

    assert_eq!(dec_bob.rumor_id, pair.rumor_id);
    assert_eq!(dec_alice.rumor_id, pair.rumor_id);
    assert_eq!(dec_bob.content, "hello dual-wrapped NIP-17");
    assert_eq!(dec_alice.content, "hello dual-wrapped NIP-17");
    assert_eq!(
        dec_alice
            .first_peer_recipient_pubkey(&alice.public_key_hex)
            .as_deref(),
        Some(bob.public_key_hex.as_str())
    );
}

#[test]
fn bitchat_private_message_falls_back_to_legacy_v2_above_nip44_ceiling_up_to_640kib() {
    let alice = generate_keypair().unwrap();
    let bob = generate_keypair().unwrap();
    let now = 1_764_460_800i64;

    // 100 KiB payload exceeds NIP-44's 65,535 B ceiling -> automatically falls back to LegacyV2.
    let large_body = format!("bitchat1:{}", "A".repeat(100_000));
    let wrap = create_bitchat_private_message(
        &large_body,
        &bob.public_key_hex,
        &alice.private_key_hex,
        EnvelopeFormat::Nip44V2,
        now,
        now,
        ANDROID_NIP17_MAX_PAST_SECONDS,
        MAX_LEGACY_V2_CIPHERTEXT_BYTES,
    )
    .unwrap();
    assert!(wrap.content.starts_with("v2:"));
    assert!(wrap.created_at <= now);
    assert!(wrap.created_at >= now - ANDROID_NIP17_MAX_PAST_SECONDS);

    // Standard 87,472 B ceiling rejects it, while 640 KiB ceiling decrypts cleanly!
    assert!(decrypt_private_message_with_options(
        &wrap,
        &bob.private_key_hex,
        MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
        true,
    )
    .is_err());

    let dec = decrypt_private_message_with_options(
        &wrap,
        &bob.private_key_hex,
        MAX_LEGACY_V2_CIPHERTEXT_BYTES,
        true,
    )
    .unwrap();
    assert_eq!(dec.format, EnvelopeFormat::LegacyV2);
    assert_eq!(dec.content, large_body);
    assert_eq!(dec.sender_pubkey, alice.public_key_hex);
}

#[test]
fn geodm_conversation_key_wire_mode_hint_and_embedded_group_payload() {
    let pubkey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let k1 = geodm_conversation_key(pubkey, "u4pru");
    let k1_upper = geodm_conversation_key(&pubkey.to_ascii_uppercase(), " U4PRU ");
    let k2 = geodm_conversation_key(pubkey, "9q8yy");
    assert_eq!(k1, k1_upper);
    assert_ne!(k1, k2);
    assert!(k1.starts_with("nostr_"));
    assert_eq!(k1.len(), 6 + 16);
    assert_ne!(k1, format!("nostr_{}", &pubkey[..16]));

    let fb = nip17_fallback_message_id(&pubkey.to_ascii_uppercase(), 12345, "hi");
    assert_eq!(fb.len(), 64);
    assert_eq!(fb, nip17_fallback_message_id(pubkey, 12345, "hi"));

    // Linked-device self-copy wire_mode_hint (`bitchat-wire` tag).
    let alice = generate_keypair().unwrap();
    let bob = generate_keypair().unwrap();
    let now = 1_764_460_800i64;
    let self_wrap = create_private_message_configured(
        "hello",
        &bob.public_key_hex,
        &alice.private_key_hex,
        &PrivateMessageOptions {
            format: EnvelopeFormat::Nip44V2,
            extra_rumor_tags: vec![
                vec!["bitchat-mid".into(), "msg-123".into()],
                vec!["bitchat-wire".into(), "bitchatLegacyV2".into()],
            ],
            wrap_recipient_pubkey_hex: Some(alice.public_key_hex.clone()),
            rumor_created_at: now,
            now_unix_secs: now,
            timestamp_randomization: Some(TimestampRandomization::Backdate {
                max_past_secs: ANDROID_NIP17_MAX_PAST_SECONDS,
            }),
            include_legacy_recipient_p_tag: false,
            max_legacy_ciphertext_bytes: MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
        },
    )
    .unwrap();
    let dec = decrypt_private_message_with_options(
        &self_wrap,
        &alice.private_key_hex,
        MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
        true,
    )
    .unwrap();
    assert_eq!(dec.original_message_id().as_deref(), Some("msg-123"));
    assert_eq!(dec.wire_mode_hint().as_deref(), Some("bitchatLegacyV2"));

    // Group payload > 65,535 bytes automatically uses packet version 2 and round-trips cleanly.
    let big_group_payload = vec![0x5Au8; 70_000];
    let embedded = encode_group_payload_for_nostr(
        MessageType::GroupMessage.as_u8(),
        &big_group_payload,
        "0102030405060708",
        Some(pubkey),
        1_700_000_000_000,
    )
    .unwrap();
    let decoded = decode_embedded_bitchat(&embedded).unwrap();
    assert_eq!(decoded.version, 2);
    assert_eq!(decoded.payload, big_group_payload);

    // Oversized base64 rejected before allocating.
    let huge = format!("bitchat1:{}", "A".repeat(2_000_000));
    assert!(decode_embedded_bitchat(&huge).is_err());
}
