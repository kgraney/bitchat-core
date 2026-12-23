use bitchat_nostr::{
    bech32_decode, bech32_encode, geohash_decode_bounds, geohash_encode, nip44_calc_padded_length,
    nip44_decrypt, nip44_encrypt_with_nonce, nip44_pad, nip44_unpad, normalize_relay_url,
    pow_calculate_difficulty, pow_validate_difficulty, EventKind, NostrEvent,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn prop_bech32_encode_decode_bijection(
        hrp in "[a-z]{1,8}",
        data in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let encoded = bech32_encode(&hrp, &data).unwrap();
        let (dec_hrp, dec_data) = bech32_decode(&encoded).unwrap();
        prop_assert_eq!(dec_hrp, hrp);
        prop_assert_eq!(dec_data, data);
    }

    #[test]
    fn prop_nip44_v2_encrypt_decrypt_roundtrip_and_tamper_rejection(
        conv_key in prop::array::uniform32(any::<u8>()),
        nonce in prop::array::uniform32(any::<u8>()),
        msg in "[ -~]{1,512}",
    ) {
        let expected_padded = nip44_calc_padded_length(msg.len()).unwrap();
        let padded = nip44_pad(msg.as_bytes()).unwrap();
        prop_assert_eq!(padded.len(), 2 + expected_padded);
        prop_assert_eq!(nip44_unpad(&padded).unwrap(), msg.as_bytes());

        let ct = nip44_encrypt_with_nonce(&msg, &conv_key, &nonce).unwrap();
        let pt = nip44_decrypt(&ct, &conv_key).unwrap();
        prop_assert_eq!(pt, msg);

        // Wrong conversation key MUST fail MAC verification
        let mut wrong_key = conv_key;
        wrong_key[0] ^= 0xFF;
        prop_assert!(nip44_decrypt(&ct, &wrong_key).is_err());
    }

    #[test]
    fn prop_geohash_bounding_box_always_contains_source_point(
        lat in -89.9999f64..89.9999f64,
        lon in -179.9999f64..179.9999f64,
        precision in 1usize..=11usize,
    ) {
        let gh = geohash_encode(lat, lon, precision);
        prop_assert_eq!(gh.len(), precision);
        let bounds = geohash_decode_bounds(&gh);
        prop_assert!(lat >= bounds.lat_min - 1e-12 && lat <= bounds.lat_max + 1e-12);
        prop_assert!(lon >= bounds.lon_min - 1e-12 && lon <= bounds.lon_max + 1e-12);
        prop_assert!(bounds.lat_min < bounds.lat_max);
        prop_assert!(bounds.lon_min < bounds.lon_max);
    }

    #[test]
    fn prop_nip13_difficulty_exact_for_arbitrary_hex_ids(
        bytes in prop::array::uniform32(any::<u8>()),
    ) {
        let hex_id = hex::encode(bytes);
        let actual = pow_calculate_difficulty(&hex_id);
        let mut expected = 0u32;
        for b in bytes {
            if b == 0 {
                expected += 8;
            } else {
                expected += b.leading_zeros();
                break;
            }
        }
        prop_assert_eq!(actual, expected);
    }

    #[test]
    fn prop_nip13_validate_enforces_committed_target_and_64_hex(
        bytes in prop::array::uniform32(any::<u8>()),
        committed in 1u32..=32u32,
        min_diff in 1u32..=32u32,
    ) {
        let hex_id = hex::encode(bytes);
        let actual = pow_calculate_difficulty(&hex_id);
        let mut evt = NostrEvent::new(
            "a".repeat(64),
            1_764_460_800,
            EventKind::TextNote.as_u32(),
            vec![vec!["nonce".into(), "42".into(), committed.to_string()]],
            "test",
        );
        evt.id = hex_id;
        let expected = committed >= min_diff && actual >= committed;
        prop_assert_eq!(pow_validate_difficulty(&evt, min_diff), expected);
    }

    #[test]
    fn prop_relay_ssrf_blocks_trailing_dot_and_private_ranges(
        sub in "[a-z0-9]{1,8}",
        b in any::<u8>(),
        c in any::<u8>(),
        d in any::<u8>(),
    ) {
        prop_assert_eq!(normalize_relay_url(&format!("wss://{sub}.localhost."), None), None);
        prop_assert_eq!(normalize_relay_url(&format!("wss://{sub}.local."), None), None);
        prop_assert_eq!(normalize_relay_url(&format!("wss://{sub}.internal"), None), None);
        prop_assert_eq!(normalize_relay_url(&format!("wss://{sub}.home.arpa"), None), None);
        prop_assert_eq!(normalize_relay_url(&format!("wss://{sub}"), None), None);
        prop_assert_eq!(normalize_relay_url(&format!("wss://0.{b}.{c}.{d}"), None), None);
        prop_assert_eq!(normalize_relay_url(&format!("wss://240.{b}.{c}.{d}"), None), None);
        prop_assert_eq!(normalize_relay_url(&format!("wss://[64:ff9b::{b}:{c}]"), None), None);
    }
}
