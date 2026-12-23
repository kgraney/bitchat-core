use std::fs;
use std::path::PathBuf;

use bitchat_nostr::{
    bech32_decode, bech32_encode, decode_embedded_bitchat, decode_npub, decode_nsec,
    decrypt_private_message, default_dm_relays, derive_xonly_public_key_hex, encode_npub,
    encode_nsec, geohash_decode_bounds, geohash_decode_center, geohash_encode, geohash_neighbors,
    is_valid_geohash, nip44_calc_padded_length, nip44_conversation_key, nip44_decrypt,
    nip44_encrypt_with_nonce, normalize_relay_url, pow_calculate_difficulty, pow_mine_event,
    pow_validate_difficulty, EnvelopeFormat, EventKind, NostrEvent,
};
use bitchat_wire::{NoisePayload, NoisePayloadType, PrivateMessagePacket};
use serde::Deserialize;

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/nostr-fixtures")
        .join(name)
}

#[derive(Deserialize)]
struct IosRecipientKey {
    recipient_private_key: String,
}

#[derive(Deserialize)]
struct AndroidFixtureMeta {
    recipient_private_key: String,
    sender_public_key: String,
}

#[test]
fn decrypts_frozen_released_ios_733098bb_private_envelope() {
    let event_json =
        fs::read_to_string(fixture_path("LegacyPrivateEnvelope733098bb.json")).unwrap();
    let key_json = fs::read_to_string(fixture_path(
        "LegacyPrivateEnvelope733098bbRecipientKey.json",
    ))
    .unwrap();
    let key: IosRecipientKey = serde_json::from_str(&key_json).unwrap();

    let gift_wrap = NostrEvent::from_json(&event_json).unwrap();
    assert_eq!(gift_wrap.kind, EventKind::GiftWrap.as_u32());
    assert!(gift_wrap.verify_signature());

    let decrypted = decrypt_private_message(&gift_wrap, &key.recipient_private_key)
        .expect("must decrypt frozen released iOS envelope");
    assert_eq!(decrypted.format, EnvelopeFormat::LegacyV2);
    assert_eq!(decrypted.rumor_id.len(), 64);
    assert!(
        decrypted.content.starts_with("bitchat1:") || !decrypted.content.is_empty(),
        "unexpected decrypted iOS content: {}",
        decrypted.content
    );
    if decrypted.content.starts_with("bitchat1:") {
        let pkt = decode_embedded_bitchat(&decrypted.content).expect("valid embedded bitchat1:");
        let noise = NoisePayload::decode(&pkt.payload).expect("valid NoisePayload");
        assert_eq!(noise.payload_type, NoisePayloadType::PrivateMessage);
        let pm = PrivateMessagePacket::decode(&noise.data).expect("valid PrivateMessagePacket");
        assert!(!pm.message_id.is_empty());
        assert!(!pm.content.is_empty());
    }
}

#[test]
fn decrypts_frozen_released_android_b7f0b33d_private_envelope() {
    let event_json =
        fs::read_to_string(fixture_path("AndroidLegacyPrivateEnvelopeB7f0b33d.json")).unwrap();
    let meta_json = fs::read_to_string(fixture_path(
        "AndroidLegacyPrivateEnvelopeB7f0b33dMetadata.json",
    ))
    .unwrap();
    let meta: AndroidFixtureMeta = serde_json::from_str(&meta_json).unwrap();

    let gift_wrap = NostrEvent::from_json(&event_json).unwrap();
    assert_eq!(gift_wrap.kind, EventKind::GiftWrap.as_u32());
    assert!(gift_wrap.verify_signature());

    let decrypted = decrypt_private_message(&gift_wrap, &meta.recipient_private_key)
        .expect("must decrypt frozen released Android envelope");
    assert_eq!(decrypted.format, EnvelopeFormat::LegacyV2);
    assert_eq!(decrypted.sender_pubkey, meta.sender_public_key);
    assert_eq!(decrypted.content, "legacy fixture from Android b7f0b33d");
}

#[test]
fn nip44_v2_official_spec_vectors_match_byte_for_byte() {
    // Official NIP-44 v2 test vectors from nostr-protocol/nips nip44.vectors.json
    let sec1 =
        hex::decode("0000000000000000000000000000000000000000000000000000000000000001").unwrap();
    let sec2 =
        hex::decode("0000000000000000000000000000000000000000000000000000000000000002").unwrap();
    let pub1 = hex::decode(derive_xonly_public_key_hex(&hex::encode(&sec1)).unwrap()).unwrap();
    let pub2 = hex::decode(derive_xonly_public_key_hex(&hex::encode(&sec2)).unwrap()).unwrap();

    assert_eq!(
        hex::encode(&pub1),
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    );
    assert_eq!(
        hex::encode(&pub2),
        "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    );

    let conv1 = nip44_conversation_key(&sec1, &pub2).unwrap();
    let conv2 = nip44_conversation_key(&sec2, &pub1).unwrap();
    assert_eq!(conv1, conv2);
    assert_eq!(
        hex::encode(conv1),
        "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d"
    );

    // NIP-44 v2 calc_padded_len vectors
    let pad_vectors = [
        (1, 32),
        (16, 32),
        (32, 32),
        (33, 64),
        (37, 64),
        (45, 64),
        (64, 64),
        (65, 96),
        (256, 256),
        (257, 320),
        (512, 512),
        (513, 640),
        (65535, 65536),
    ];
    for (unpadded, expected) in pad_vectors {
        assert_eq!(nip44_calc_padded_length(unpadded).unwrap(), expected);
    }
    assert!(nip44_calc_padded_length(0).is_err());
    assert!(nip44_calc_padded_length(65536).is_err());

    // Official NIP-44 v2 encrypt/decrypt vector (plaintext = "a", nonce = 0x00..01)
    let nonce: [u8; 32] =
        hex::decode("0000000000000000000000000000000000000000000000000000000000000001")
            .unwrap()
            .try_into()
            .unwrap();
    let expected_official = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb";
    let payload = nip44_encrypt_with_nonce("a", &conv1, &nonce).unwrap();
    assert_eq!(payload, expected_official);
    assert_eq!(nip44_decrypt(expected_official, &conv2).unwrap(), "a");

    // Cross-check decrypt/encrypt roundtrip on large & multi-byte UTF-8 plaintexts
    for msg in [
        "a",
        "hello 🌍 from bitchat!",
        &"x".repeat(513),
        &"z".repeat(4096),
    ] {
        let ct = nip44_encrypt_with_nonce(msg, &conv1, &nonce).unwrap();
        assert_eq!(nip44_decrypt(&ct, &conv2).unwrap(), msg);
    }
}

#[test]
fn bech32_strict_padding_and_android_contract_vectors_match() {
    // Canonical zero npub from Bech32PaddingTest.kt
    let npub = "npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzqujme";
    let (hrp, key) = bech32_decode(npub).unwrap();
    assert_eq!(hrp, "npub");
    assert_eq!(key, vec![0u8; 32]);
    assert_eq!(bech32_encode(&hrp, &key).unwrap(), npub);
    assert_eq!(decode_npub(npub).unwrap(), [0u8; 32]);
    assert_eq!(encode_npub(&[0u8; 32]).unwrap(), npub);

    // Nonzero discarded padding bit with valid checksum MUST fail
    assert!(
        bech32_decode("npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqplkg8xt").is_err()
    );
    // Superfluous whole 5-bit padding symbol MUST fail
    assert!(bech32_decode("test1q6j8x73").is_err());

    // Empty and >83-char HRPs MUST fail
    assert!(bech32_decode("10a06t8").is_err());
    assert!(bech32_decode(&format!("{}1e5y3yu", "x".repeat(84))).is_err());
    assert!(bech32_encode("", &[]).is_err());
    assert!(bech32_encode(&"x".repeat(84), &[]).is_err());

    // Mixed case MUST fail; all-uppercase succeeds and lowercases HRP
    assert!(bech32_decode(&npub.to_uppercase()).is_ok());
    let mixed = format!("Npub{}", &npub[4..]);
    assert!(bech32_decode(&mixed).is_err());

    // All lengths 0..=128 (including Nostr extended payloads > 90 chars) roundtrip cleanly
    for len in 0..=128 {
        let bytes: Vec<u8> = (0..len).map(|i| ((i * 37) & 0xFF) as u8).collect();
        let encoded = bech32_encode("nprofile", &bytes).unwrap();
        let (d_hrp, d_bytes) = bech32_decode(&encoded).unwrap();
        assert_eq!(d_hrp, "nprofile");
        assert_eq!(d_bytes, bytes);
    }

    // nsec roundtrip
    let sk = [0x42u8; 32];
    let nsec = encode_nsec(&sk).unwrap();
    assert!(nsec.starts_with("nsec1"));
    assert_eq!(decode_nsec(&nsec).unwrap(), sk);
    assert!(decode_npub(&nsec).is_err());
}

#[test]
fn nip13_pow_difficulty_validation_and_mining() {
    let pad52 = "f".repeat(52);
    assert_eq!(
        pow_calculate_difficulty(&format!("0000ffffffff{pad52}")),
        16
    );
    assert_eq!(
        pow_calculate_difficulty(&format!("00007fffffff{pad52}")),
        17
    );
    assert_eq!(
        pow_calculate_difficulty(&format!("00003fffffff{pad52}")),
        18
    );
    assert_eq!(
        pow_calculate_difficulty(&format!("00001fffffff{pad52}")),
        19
    );
    assert_eq!(
        pow_calculate_difficulty(&format!("00000fffffff{pad52}")),
        20
    );
    assert_eq!(pow_calculate_difficulty(&format!("800000000000{pad52}")), 0);
    // Non-64-char or malformed hex tails must strictly return 0 (never > 256 or accept garbage)
    assert_eq!(pow_calculate_difficulty("0000ffffffff"), 0);
    assert_eq!(pow_calculate_difficulty(&"0".repeat(100)), 0);
    assert_eq!(
        pow_calculate_difficulty(&format!("00001{}", "g".repeat(59))),
        0
    );

    let pk = derive_xonly_public_key_hex(&"01".repeat(32)).unwrap();
    let base = NostrEvent::new(
        &pk,
        1_764_460_800,
        EventKind::TextNote.as_u32(),
        vec![],
        "pow test",
    );

    // Without nonce tag, fails validation for difficulty >= 1 even if id starts with zeros
    let mut fake = base.clone();
    fake.id = "0".repeat(64);
    assert!(!pow_validate_difficulty(&fake, 8));
    assert!(pow_validate_difficulty(&fake, 0));

    // Mine to difficulty 10 deterministically and verify
    let mined = pow_mine_event(&base, 10, 0, 100_000)
        .unwrap()
        .expect("should mine 10 bits easily");
    assert!(pow_validate_difficulty(&mined, 10));
    assert!(pow_calculate_difficulty(&mined.id) >= 10);
    assert_eq!(mined.id, mined.compute_event_id_hex().unwrap());

    // Committed difficulty below required minimum is rejected even if actual bits >= minimum
    let mut low_commit = mined.clone();
    low_commit.tags = vec![vec!["nonce".into(), "1".into(), "4".into()]];
    low_commit.id = "0000".to_string() + &"f".repeat(60);
    assert!(!pow_validate_difficulty(&low_commit, 8));
}

#[test]
fn geohash_and_relay_url_normalization_match_ios_and_android() {
    // Classic geohash test point: (57.64911, 10.40744) -> "u4pruydqqvj"
    assert_eq!(geohash_encode(57.64911, 10.40744, 11), "u4pruydqqvj");
    assert!(is_valid_geohash("u4pru"));
    assert!(is_valid_geohash("U4PRU"));
    assert!(!is_valid_geohash(""));
    assert!(!is_valid_geohash("u4pruydqqvj01")); // 13 chars > 12
    assert!(!is_valid_geohash("u4pri")); // 'i' invalid in base32 geohash

    let center = geohash_decode_center("u4pruydqqvj");
    assert!((center.lat - 57.64911).abs() < 1e-4);
    assert!((center.lon - 10.40744).abs() < 1e-4);
    let bounds = geohash_decode_bounds("u4pru");
    assert!(bounds.lat_min < center.lat && center.lat < bounds.lat_max);
    assert!(bounds.lon_min < center.lon && center.lon < bounds.lon_max);

    let neigh = geohash_neighbors("u4pru");
    assert_eq!(neigh.len(), 8);
    assert!(!neigh.contains(&"u4pru".to_string()));
    // Antimeridian wrap: cell near lon=180 wraps around to lon=-180
    let anti = geohash_encode(0.0, 179.99, 5);
    assert_eq!(geohash_neighbors(&anti).len(), 8);
    // North pole omits northern 3 cells -> 5 neighbors
    let north_pole = geohash_encode(89.999, 0.0, 5);
    assert_eq!(geohash_neighbors(&north_pole).len(), 5);

    // Built-in default relays match iOS & Android alignment
    assert_eq!(
        default_dm_relays(),
        vec![
            "wss://relay.damus.io",
            "wss://nos.lol",
            "wss://relay.primal.net",
            "wss://offchain.pub",
        ]
    );

    // Relay URL normalization rules
    assert_eq!(
        normalize_relay_url("  HTTPS://Relay.Damus.IO:443/  ", None).as_deref(),
        Some("wss://relay.damus.io")
    );
    assert_eq!(
        normalize_relay_url("relay.damus.io", Some("wss")).as_deref(),
        Some("wss://relay.damus.io")
    );
    assert_eq!(
        normalize_relay_url("ws://abc123def456.onion:80/", None).as_deref(),
        Some("ws://abc123def456.onion")
    );
    // Reject cleartext ws on public internet, localhost, private IPs, userinfo, query
    assert_eq!(normalize_relay_url("ws://relay.damus.io", None), None);
    assert_eq!(normalize_relay_url("wss://localhost:8080", None), None);
    assert_eq!(normalize_relay_url("wss://127.0.0.1", None), None);
    assert_eq!(normalize_relay_url("wss://192.168.1.1", None), None);
    assert_eq!(normalize_relay_url("wss://10.0.0.5", None), None);
    assert_eq!(
        normalize_relay_url("wss://user:pass@relay.damus.io", None),
        None
    );
    assert_eq!(
        normalize_relay_url("wss://relay.damus.io?foo=bar", None),
        None
    );
}
