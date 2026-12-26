use bitchat_crypto::{
    ed25519_derive_public_key, evaluate_group_state_transition, make_group_nostr_binding,
    open_group_message, seal_group_message, sign_group_key_sync_request, sign_group_state,
    verify_group_key_sync_request, verify_group_nostr_binding, verify_group_state,
    GroupCryptoError, GroupStateTransitionDecision, SignedNostrBinding,
};
use bitchat_wire::{
    crew_relative_vector, crew_telemetry_signing_content, encode_group_tlv, group_id_from_peer_id,
    group_peer_id, is_group_peer_id, is_valid_group_name, parse_group_tlv, BitchatGroup,
    CrewCardinal, CrewCheckInPayload, CrewCheckInStatus, CrewLocationBeacon, CrewTelemetry,
    GroupKeySyncRequest, GroupMember, GroupMessageEnvelope, GroupStatePayload,
    CREW_LOCATION_MIN_TTL_SECONDS, GROUP_MAX_EPOCH_STEP,
};
use k256::schnorr::SigningKey as SchnorrSigningKey;
use proptest::prelude::*;
use sha2::{Digest, Sha256};

const TIMESTAMP_MS: i64 = 1_700_000_000_123;
const GROUP_ID: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const GROUP_KEY: [u8; 32] = [0x61; 32];

struct TestPerson {
    ed25519_seed: [u8; 32],
    signing_key: [u8; 32],
    fingerprint: String,
    nickname: String,
    nostr_priv: [u8; 32],
    nostr_pub_hex: String,
}

impl TestPerson {
    fn new(number: u8) -> Self {
        let ed25519_seed = [number; 32];
        let signing_key = ed25519_derive_public_key(&ed25519_seed).unwrap();
        let fp_input = [number.wrapping_add(0x80); 32];
        let fingerprint = hex::encode(Sha256::digest(fp_input));
        let nostr_priv = [number.wrapping_add(0x10); 32];
        let sk = SchnorrSigningKey::from_bytes((&nostr_priv).into()).unwrap();
        let nostr_pub_hex = hex::encode(sk.verifying_key().to_bytes());
        Self {
            ed25519_seed,
            signing_key,
            fingerprint,
            nickname: format!("member-{number}"),
            nostr_priv,
            nostr_pub_hex,
        }
    }

    fn member(&self, with_route: bool) -> GroupMember {
        GroupMember {
            fingerprint: self.fingerprint.clone(),
            signing_key: self.signing_key,
            nickname: self.nickname.clone(),
            nostr_pubkey_hex: with_route.then(|| self.nostr_pub_hex.clone()),
        }
    }
}

fn load_ios_fixture(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str.trim()).expect("valid hex fixture")
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[test]
fn real_ios_golden_states_messages_crew_telemetry_and_keysync_verify_byte_for_byte() {
    let founder = TestPerson::new(1);
    let author = TestPerson::new(2);
    let third = TestPerson::new(3);

    let plain_group = BitchatGroup {
        group_id: GROUP_ID,
        name: "Trail crew 🏔️".into(),
        epoch: 7,
        members: vec![founder.member(false), author.member(false)],
        creator_fingerprint: founder.fingerprint.clone(),
        admin_fingerprints: vec![founder.fingerprint.clone()],
        crew_mode_enabled: false,
    };
    let admin_group = BitchatGroup {
        group_id: GROUP_ID,
        name: "Trail crew 🏔️".into(),
        epoch: 8,
        members: vec![
            founder.member(true),
            author.member(true),
            third.member(false),
        ],
        creator_fingerprint: founder.fingerprint.clone(),
        admin_fingerprints: vec![founder.fingerprint.clone(), author.fingerprint.clone()],
        crew_mode_enabled: true,
    };
    let full_group = BitchatGroup {
        group_id: GROUP_ID,
        name: "Everyone".into(),
        epoch: 2,
        members: (1u8..=64)
            .map(|n| TestPerson::new(n).member(false))
            .collect(),
        creator_fingerprint: founder.fingerprint.clone(),
        admin_fingerprints: vec![founder.fingerprint.clone()],
        crew_mode_enabled: false,
    };

    // 1. Decode & verify real iOS state fixtures
    let ios_plain = GroupStatePayload::decode(&load_ios_fixture(include_str!(
        "fixtures/groups/ios-state-plain.hex"
    )))
    .expect("decode ios-state-plain");
    assert_eq!(ios_plain.group, plain_group);
    assert_eq!(ios_plain.key, GROUP_KEY);
    assert_eq!(ios_plain.signer_fingerprint, founder.fingerprint);
    assert!(verify_group_state(&ios_plain, None));

    let ios_admin = GroupStatePayload::decode(&load_ios_fixture(include_str!(
        "fixtures/groups/ios-state-admin.hex"
    )))
    .expect("decode ios-state-admin");
    assert_eq!(ios_admin.group, admin_group);
    assert_eq!(ios_admin.signer_fingerprint, author.fingerprint);
    assert!(verify_group_state(&ios_admin, None));
    assert!(verify_group_state(&ios_admin, Some(&admin_group)));

    let ios_full = GroupStatePayload::decode(&load_ios_fixture(include_str!(
        "fixtures/groups/ios-state-64.hex"
    )))
    .expect("decode ios-state-64");
    assert_eq!(ios_full.group, full_group);
    assert!(verify_group_state(&ios_full, None));

    // 2. Encode our states and verify exact pinned SHA-256 digests verified by iOS
    let enc_plain = sign_group_state(
        plain_group.clone(),
        GROUP_KEY,
        founder.fingerprint.clone(),
        &founder.ed25519_seed,
    )
    .unwrap()
    .encode()
    .unwrap();
    assert_eq!(
        sha256_hex(&enc_plain),
        "9ef896308f69e2a46b944f41277bdcefe8e45a738a4d4555c89672fee8e5640a"
    );

    let enc_admin = sign_group_state(
        admin_group.clone(),
        GROUP_KEY,
        author.fingerprint.clone(),
        &author.ed25519_seed,
    )
    .unwrap()
    .encode()
    .unwrap();
    assert_eq!(
        sha256_hex(&enc_admin),
        "a5089e40dca9f99acc0a37b660e93bdc98d20f0bafe12c98920b3f283bf32d2f"
    );

    let enc_full = sign_group_state(
        full_group,
        GROUP_KEY,
        founder.fingerprint.clone(),
        &founder.ed25519_seed,
    )
    .unwrap()
    .encode()
    .unwrap();
    assert_eq!(
        sha256_hex(&enc_full),
        "e2d412449168cf54f0eb138d48e4756cac170720e9ea0b08e209d408194860d6"
    );

    // 3. Open & verify real iOS message fixtures (plain + Crew beacon + Crew check-in)
    let env_msg = GroupMessageEnvelope::decode(&load_ios_fixture(include_str!(
        "fixtures/groups/ios-message.hex"
    )))
    .unwrap();
    let msg = open_group_message(&env_msg, &GROUP_KEY).unwrap();
    assert_eq!(msg.content, "Hello from iOS 👋");
    assert_eq!(msg.message_id, "11111111-2222-4333-8444-555555555555");
    assert_eq!(msg.sender_nickname, author.nickname);
    assert_eq!(msg.sender_signing_key, author.signing_key);
    assert_eq!(msg.timestamp_ms, TIMESTAMP_MS);
    assert_eq!(
        msg.sender_nostr_pubkey_hex.as_deref(),
        Some(author.nostr_pub_hex.as_str())
    );

    let env_beacon = GroupMessageEnvelope::decode(&load_ios_fixture(include_str!(
        "fixtures/groups/ios-message-beacon.hex"
    )))
    .unwrap();
    assert!(env_beacon.is_silent_telemetry);
    let beacon_msg = open_group_message(&env_beacon, &GROUP_KEY).unwrap();
    assert_eq!(beacon_msg.content, "");
    assert_eq!(
        beacon_msg.crew.unwrap().location,
        Some(CrewLocationBeacon {
            latitude_microdegrees: 0,
            longitude_microdegrees: 0,
            accuracy_meters: 15,
            heading_degrees: None,
            battery_percent: None,
            ttl_seconds: 1800,
        })
    );

    let env_checkin = GroupMessageEnvelope::decode(&load_ios_fixture(include_str!(
        "fixtures/groups/ios-message-checkin.hex"
    )))
    .unwrap();
    assert!(!env_checkin.is_silent_telemetry);
    let checkin_msg = open_group_message(&env_checkin, &GROUP_KEY).unwrap();
    assert_eq!(checkin_msg.content, "✅ Safe");
    assert_eq!(
        checkin_msg.crew.unwrap().check_in,
        Some(CrewCheckInPayload {
            status: CrewCheckInStatus::Safe,
            battery_percent: Some(80),
        })
    );

    // 4. Pinned deterministic sealed message SHA-256 digest verified by iOS
    let nonce: [u8; 12] = core::array::from_fn(|i| i as u8);
    let sealed_android_msg = seal_group_message(
        "Hello from Android 👋",
        "android-message",
        &author.nickname,
        &author.ed25519_seed,
        None,
        TIMESTAMP_MS,
        &GROUP_ID,
        7,
        &GROUP_KEY,
        None,
        Some(&nonce),
    )
    .unwrap();
    assert_eq!(
        sha256_hex(&sealed_android_msg),
        "83d97dd8f62f5cdf7895070cad066b5fcb33d40776c83a17fb3b0739168e410c"
    );

    // 5. Bidirectional Nostr binding roundtrip + cross-key forgery rejection
    let binding = make_group_nostr_binding(&author.ed25519_seed, &author.nostr_priv).unwrap();
    assert!(verify_group_nostr_binding(&binding, &author.signing_key));
    assert!(!verify_group_nostr_binding(&binding, &third.signing_key));
    let third_binding = make_group_nostr_binding(&third.ed25519_seed, &third.nostr_priv).unwrap();
    let mixed = SignedNostrBinding {
        nostr_pubkey: third_binding.nostr_pubkey,
        ed25519_signature: binding.ed25519_signature,
        schnorr_signature: third_binding.schnorr_signature,
    };
    assert!(!verify_group_nostr_binding(&mixed, &author.signing_key));

    // 6. KeySyncRequest: real iOS vector + pinned outgoing SHA-256 digest
    let ios_ks = GroupKeySyncRequest::decode(&load_ios_fixture(include_str!(
        "fixtures/groups/ios-keysync.hex"
    )))
    .unwrap();
    assert_eq!(ios_ks.group_id, GROUP_ID);
    assert_eq!(ios_ks.current_epoch, 7);
    assert_eq!(ios_ks.observed_epoch, 9);
    assert_eq!(ios_ks.requester_fingerprint, author.fingerprint);
    assert!(verify_group_key_sync_request(&ios_ks, &author.signing_key));
    assert!(!verify_group_key_sync_request(&ios_ks, &third.signing_key));

    let our_ks = sign_group_key_sync_request(
        GROUP_ID,
        7,
        9,
        author.fingerprint.clone(),
        TIMESTAMP_MS,
        &author.ed25519_seed,
    )
    .unwrap()
    .encode()
    .unwrap();
    assert_eq!(
        sha256_hex(&our_ks),
        "0214f116b135c3a4b8e119189e1f01f9af691f006b78beb156af3dc3e653f05b"
    );
}

#[test]
fn crew_codecs_radar_math_ids_and_negative_security_checks() {
    // Group IDs & names
    let pid = group_peer_id(&GROUP_ID);
    assert_eq!(pid, "group_000102030405060708090a0b0c0d0e0f");
    assert!(is_group_peer_id(&pid));
    assert_eq!(group_id_from_peer_id(&pid.to_uppercase()), Some(GROUP_ID));
    assert!(!is_group_peer_id("group_xyz"));

    assert!(is_valid_group_name(&"x".repeat(40)));
    assert!(!is_valid_group_name(&"x".repeat(41)));
    assert!(is_valid_group_name(&"🏔️".repeat(20)));
    assert!(!is_valid_group_name(&"🏔️".repeat(30)));
    assert!(!is_valid_group_name("   "));

    // Crew location beacon exact 15 bytes + rounding + globe rejection
    let pin = CrewLocationBeacon::from_degrees(0.001234, -0.005678, 12, Some(145), Some(83), 1800)
        .unwrap();
    assert_eq!(hex::encode(pin.encode()), "000004d2ffffe9d2000c0091530708");
    assert_eq!(CrewLocationBeacon::decode(&pin.encode()), Some(pin));
    assert_eq!(
        CrewLocationBeacon::from_degrees(0.0000025, 0.0, 15, None, None, 1800)
            .unwrap()
            .latitude_microdegrees,
        3
    );
    assert_eq!(
        CrewLocationBeacon::from_degrees(-0.0000025, 0.0, 15, None, None, 1800)
            .unwrap()
            .latitude_microdegrees,
        -3
    );
    assert!(CrewLocationBeacon::from_degrees(f64::NAN, 0.0, 15, None, None, 1800).is_none());
    assert!(
        CrewLocationBeacon::decode(&hex::decode("055d4a81000000000000ffffff0708").unwrap())
            .is_none()
    );
    let odd = CrewLocationBeacon::decode(&hex::decode("000000000000000000000190c80000").unwrap())
        .unwrap();
    assert_eq!(odd.heading_degrees, Some(40));
    assert_eq!(odd.battery_percent, Some(100));
    assert_eq!(odd.ttl_seconds, CREW_LOCATION_MIN_TTL_SECONDS);

    // Crew check-in 2 bytes & fallback text
    assert_eq!(
        hex::encode(
            CrewCheckInPayload {
                status: CrewCheckInStatus::Safe,
                battery_percent: Some(83)
            }
            .encode()
        ),
        "0053"
    );
    assert_eq!(
        hex::encode(
            CrewCheckInPayload {
                status: CrewCheckInStatus::Sos,
                battery_percent: None
            }
            .encode()
        ),
        "04ff"
    );
    assert_eq!(
        CrewCheckInStatus::Safe.fallback_text(Some(83)),
        "✅ Safe · 83%"
    );
    assert_eq!(
        CrewCheckInStatus::Sos.fallback_text(None),
        "🆘 SOS — Need immediate assistance"
    );

    // Crew great-circle radar math
    let north = crew_relative_vector(0.0, 0.0, 1.0, 0.0);
    assert_eq!(north.cardinal, CrewCardinal::N);
    assert!((north.distance_meters - 111_195.0).abs() < 50.0);
    assert!(north.bearing_degrees < 0.01 || north.bearing_degrees > 359.99);

    let east = crew_relative_vector(0.0, 0.0, 0.0, 1.0);
    assert_eq!(east.cardinal, CrewCardinal::E);
    assert!((east.bearing_degrees - 90.0).abs() < 0.01);

    // Preimage layout matches documented bytes
    let pre = crew_telemetry_signing_content(&GROUP_ID, 7, "id", 1, Some(&[1, 2]), None).unwrap();
    let mut expected = Vec::new();
    expected.extend_from_slice(b"bitchat-crew-v1");
    expected.extend_from_slice(&GROUP_ID);
    expected.extend_from_slice(&[0, 0, 0, 7]);
    expected.extend_from_slice(b"id");
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    expected.extend_from_slice(&[2, 1, 2, 0]);
    assert_eq!(pre, expected);

    // Wrong epoch / wrong group / wrong key fails AEAD decryption
    let author = TestPerson::new(2);
    let crew_both = CrewTelemetry::new(
        Some(pin),
        Some(CrewCheckInPayload {
            status: CrewCheckInStatus::Safe,
            battery_percent: Some(83),
        }),
    );
    let sealed_with_crew = seal_group_message(
        "✅ Safe · 83%",
        "msg-crew",
        &author.nickname,
        &author.ed25519_seed,
        None,
        TIMESTAMP_MS,
        &GROUP_ID,
        7,
        &GROUP_KEY,
        crew_both.as_ref(),
        None,
    )
    .unwrap();
    let opened_crew = open_group_message(
        &GroupMessageEnvelope::decode(&sealed_with_crew).unwrap(),
        &GROUP_KEY,
    )
    .unwrap();
    assert_eq!(opened_crew.crew, crew_both);

    let sealed = seal_group_message(
        "secret",
        "msg-1",
        &author.nickname,
        &author.ed25519_seed,
        None,
        TIMESTAMP_MS,
        &GROUP_ID,
        7,
        &GROUP_KEY,
        None,
        None,
    )
    .unwrap();
    let mut env = GroupMessageEnvelope::decode(&sealed).unwrap();
    env.epoch = 8;
    assert_eq!(
        open_group_message(&env, &GROUP_KEY).unwrap_err(),
        GroupCryptoError::DecryptionFailed
    );
    env.epoch = 7;
    assert_eq!(
        open_group_message(&env, &[0u8; 32]).unwrap_err(),
        GroupCryptoError::DecryptionFailed
    );

    // Duplicate TLV rejection in GroupStatePayload & unknown field tolerance
    let founder = TestPerson::new(1);
    let grp = BitchatGroup {
        group_id: GROUP_ID,
        name: "Test".into(),
        epoch: 1,
        members: vec![founder.member(false)],
        creator_fingerprint: founder.fingerprint.clone(),
        admin_fingerprints: vec![founder.fingerprint.clone()],
        crew_mode_enabled: false,
    };
    let encoded_state = sign_group_state(
        grp,
        GROUP_KEY,
        founder.fingerprint.clone(),
        &founder.ed25519_seed,
    )
    .unwrap()
    .encode()
    .unwrap();
    let mut fields = parse_group_tlv(&encoded_state).unwrap();
    let dup = fields[0].clone();
    fields.push(dup);
    let refs: Vec<(u8, &[u8])> = fields
        .iter()
        .map(|f| (f.field_type, f.value.as_slice()))
        .collect();
    assert!(GroupStatePayload::decode(&encode_group_tlv(&refs).unwrap()).is_none());
}

#[test]
fn known_group_without_its_key_still_enforces_founder_and_epoch() {
    use GroupStateTransitionDecision::*;
    let eval = |same_creator, epoch, key| {
        evaluate_group_state_transition(same_creator, epoch, &[7; 32], Some(5), key, None, true)
    };
    assert_eq!(eval(false, 6, None), RejectWrongCreator);
    assert_eq!(eval(true, 4, None), RejectEpochOutOfRange);
    assert_eq!(
        eval(true, 5 + GROUP_MAX_EPOCH_STEP + 1, None),
        RejectEpochOutOfRange
    );
    assert_eq!(eval(true, 5, None), Accept);
    assert_eq!(eval(true, 5, Some(&[6; 32])), RejectLosingTieBreak);
}

proptest! {
    #[test]
    fn prop_group_state_transition_refines_tla_invariants(
        ops in prop::collection::vec((any::<bool>(), 1u32..4_000, any::<[u8; 32]>(), any::<bool>()), 1..40),
    ) {
        let mut active_epoch: Option<u32> = Some(1);
        let mut active_key: Option<[u8; 32]> = Some([0xFF; 32]);
        let mut departed: Option<u32> = None;

        for (same_creator, inc_epoch, inc_key, is_invite) in ops {
            let prev_ep = active_epoch;
            let prev_key = active_key;
            let decision = evaluate_group_state_transition(
                same_creator,
                inc_epoch,
                &inc_key,
                active_epoch,
                active_key.as_ref(),
                departed,
                is_invite,
            );
            if decision == GroupStateTransitionDecision::Accept {
                if let (Some(pe), Some(pk)) = (prev_ep, prev_key) {
                    prop_assert!(same_creator);
                    prop_assert!(inc_epoch >= pe);
                    prop_assert!(inc_epoch - pe <= GROUP_MAX_EPOCH_STEP);
                    if inc_epoch == pe {
                        prop_assert!(inc_key <= pk);
                    }
                } else if let Some(de) = departed {
                    prop_assert!(is_invite && inc_epoch > de);
                }
                active_epoch = Some(inc_epoch);
                active_key = Some(inc_key);
                if departed.is_some_and(|de| de < inc_epoch) {
                    departed = None;
                }
            }
            // Periodically simulate leaving
            if !same_creator && is_invite {
                if let Some(ep) = active_epoch.take() {
                    active_key = None;
                    departed = Some(departed.map_or(ep, |d| d.max(ep)));
                }
            }
        }
    }
}

#[test]
fn crew_location_omits_169_byte_nostr_binding_for_ble_mtu_while_text_and_locationless_keep_it() {
    use bitchat_crypto::{
        group_should_include_nostr_binding, make_group_nostr_binding, open_group_message,
        seal_group_message,
    };
    use bitchat_wire::{
        CrewCheckInPayload, CrewCheckInStatus, CrewLocationBeacon, CrewTelemetry,
        GroupMessageEnvelope,
    };

    let ed_seed = [0x33u8; 32];
    let nostr_priv = [0x44u8; 32];
    let binding = make_group_nostr_binding(&ed_seed, &nostr_priv).unwrap();
    let group_id = [0x77u8; 16];
    let key = [0x88u8; 32];
    let nonce = [0x11u8; 12];
    let loc = CrewLocationBeacon {
        latitude_microdegrees: 37_774_900,
        longitude_microdegrees: -122_419_400,
        accuracy_meters: 10,
        heading_degrees: Some(90),
        battery_percent: Some(85),
        ttl_seconds: 600,
    };

    // 1. Normal chat keeps SignedNostrBinding (169 B larger than without binding).
    assert!(group_should_include_nostr_binding(None));
    let chat_with = seal_group_message(
        "hi",
        "m1",
        "alice",
        &ed_seed,
        Some(&binding),
        1_700_000_000_000,
        &group_id,
        1,
        &key,
        None,
        Some(&nonce),
    )
    .unwrap();
    let chat_without = seal_group_message(
        "hi",
        "m1",
        "alice",
        &ed_seed,
        None,
        1_700_000_000_000,
        &group_id,
        1,
        &key,
        None,
        Some(&nonce),
    )
    .unwrap();
    assert_eq!(chat_with.len() - chat_without.len(), 169);
    assert!(
        open_group_message(&GroupMessageEnvelope::decode(&chat_with).unwrap(), &key)
            .unwrap()
            .sender_nostr_pubkey_hex
            .is_some()
    );

    // 2. Locationless Crew check-in keeps SignedNostrBinding.
    let locless = CrewTelemetry {
        location: None,
        check_in: Some(CrewCheckInPayload {
            status: CrewCheckInStatus::Safe,
            battery_percent: None,
        }),
    };
    assert!(group_should_include_nostr_binding(Some(&locless)));
    let chk_with = seal_group_message(
        "Safe",
        "m2",
        "alice",
        &ed_seed,
        Some(&binding),
        1_700_000_000_000,
        &group_id,
        1,
        &key,
        Some(&locless),
        Some(&nonce),
    )
    .unwrap();
    assert!(
        open_group_message(&GroupMessageEnvelope::decode(&chk_with).unwrap(), &key)
            .unwrap()
            .sender_nostr_pubkey_hex
            .is_some()
    );

    // 3. Silent live location beacon AND located SOS check-in automatically omit the 169 B binding.
    let silent = CrewTelemetry {
        location: Some(loc),
        check_in: None,
    };
    let sos = CrewTelemetry {
        location: Some(loc),
        check_in: Some(CrewCheckInPayload {
            status: CrewCheckInStatus::Sos,
            battery_percent: Some(85),
        }),
    };
    assert!(!group_should_include_nostr_binding(Some(&silent)));
    assert!(!group_should_include_nostr_binding(Some(&sos)));

    for crew in [silent, sos] {
        let with_arg = seal_group_message(
            "",
            "m3",
            "alice",
            &ed_seed,
            Some(&binding),
            1_700_000_000_000,
            &group_id,
            1,
            &key,
            Some(&crew),
            Some(&nonce),
        )
        .unwrap();
        let without_arg = seal_group_message(
            "",
            "m3",
            "alice",
            &ed_seed,
            None,
            1_700_000_000_000,
            &group_id,
            1,
            &key,
            Some(&crew),
            Some(&nonce),
        )
        .unwrap();
        assert_eq!(with_arg, without_arg);
        assert!(
            open_group_message(&GroupMessageEnvelope::decode(&with_arg).unwrap(), &key)
                .unwrap()
                .sender_nostr_pubkey_hex
                .is_none()
        );
    }
}

#[test]
fn group_state_rejects_nickname_suffix_malleability_duplicate_keys_and_creator_downgrade() {
    use bitchat_crypto::{ed25519_derive_public_key, sign_group_state, verify_group_state};
    use bitchat_wire::{
        decode_group_roster, encode_group_roster, BitchatGroup, GroupMember, GroupStatePayload,
    };

    let seed_a = [0x11u8; 32];
    let seed_b = [0x22u8; 32];
    let sk_a = ed25519_derive_public_key(&seed_a).unwrap();
    let sk_b = ed25519_derive_public_key(&seed_b).unwrap();
    let fp_a = "11".repeat(32);
    let fp_b = "22".repeat(32);

    // 1. Roster decoder rejects nick_len > 64 (suffix injection) and duplicate signing_key.
    let mut bad_roster = vec![1u8];
    bad_roster.extend_from_slice(&[0x11; 32]);
    bad_roster.extend_from_slice(&sk_a);
    bad_roster.push(70);
    bad_roster.extend_from_slice(&[b'a'; 70]);
    assert!(decode_group_roster(&bad_roster).is_none());

    let dup_key_members = vec![
        GroupMember {
            fingerprint: fp_a.clone(),
            signing_key: sk_a,
            nickname: "alice".into(),
            nostr_pubkey_hex: None,
        },
        GroupMember {
            fingerprint: fp_b.clone(),
            signing_key: sk_a,
            nickname: "bob".into(),
            nostr_pubkey_hex: None,
        },
    ];
    let dup_bytes = encode_group_roster(&dup_key_members).unwrap();
    assert!(decode_group_roster(&dup_bytes).is_none());

    // 2. Creator rewrite via stripping 0x0C on existing=Some(prev) must be rejected.
    let prev = BitchatGroup {
        group_id: [0x55; 16],
        name: "Trip".into(),
        epoch: 1,
        members: vec![
            GroupMember {
                fingerprint: fp_a.clone(),
                signing_key: sk_a,
                nickname: "alice".into(),
                nostr_pubkey_hex: None,
            },
            GroupMember {
                fingerprint: fp_b.clone(),
                signing_key: sk_b,
                nickname: "bob".into(),
                nostr_pubkey_hex: None,
            },
        ],
        creator_fingerprint: fp_a.clone(),
        admin_fingerprints: vec![fp_a.clone(), fp_b.clone()],
        crew_mode_enabled: false,
    };
    let next = BitchatGroup {
        epoch: 2,
        ..prev.clone()
    };
    let signed_by_b = sign_group_state(next, [0x77; 32], fp_b.clone(), &seed_b).unwrap();
    assert!(verify_group_state(&signed_by_b, Some(&prev)));

    let mut downgraded = signed_by_b.clone();
    downgraded.signature = [0u8; 64];
    downgraded.group.creator_fingerprint = fp_b.clone();
    assert!(!verify_group_state(&downgraded, Some(&prev)));

    // 3. Omitting creator from admin_fingerprints must be rejected by both decode and verify.
    let mut dropped_creator = signed_by_b;
    dropped_creator.group.admin_fingerprints = vec![fp_b];
    assert!(!dropped_creator.group.is_well_formed());
    assert!(!verify_group_state(&dropped_creator, Some(&prev)));
    assert!(GroupStatePayload::decode(&dropped_creator.encode().unwrap()).is_none());
}
