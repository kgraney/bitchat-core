//! Regression tests for correctness & security audit fixes in `bitchat-nostr`.

use std::collections::{BTreeMap, HashMap};

use bitchat_nostr::{
    classify_decrypted_dm, create_bitchat_private_message, create_private_message_configured,
    decide_remote_relay_directory_csv, decode_push_binary_metadata, encode_npub,
    encode_signed_favorite_control, evaluate_inbound_favorite_control, filter_allowed_relays,
    friend_invite_sign_binding, friend_invite_sign_ed25519_binding, generate_keypair,
    geodm_conversation_key, meets_retention_threshold, normalize_relay_url,
    resolve_blossom_upload_targets, resolve_contact, validate_push_gateway_url,
    validate_relay_directory_csv, validate_remote_https_url_with_options, BlossomMediaPool,
    ContactFavoriteBinding, ContactResolutionSnapshot, DecryptedPrivateMessage, EnvelopeFormat,
    FavoriteControlAdmission, FavoriteControlAdmissionInput, FavoriteControlRejectReason,
    FavoriteControlTransport, HeldRelayDirectory, HomeFeedSession, NostrDmDropReason,
    NostrDmInboundAction, NostrDmInboundContext, NostrEvent, PendingEventQueue,
    PlaceFeedReactionToggleAction, PlaceFeedSession, PrivateMessageOptions, RelayBackoffPolicy,
    RelayDirectoryValidationPolicy, RelayQuarantineConfig, RelayQuarantineTracker,
    RelayStrikeOutcome, RemoteRelayDirectoryDecision, ScopedInboundPrecheck,
    SubscriptionScopedInboundGate, TimestampRandomization, TorFailureWaveTracker, TorWaveDecision,
    RELAY_DIRECTORY_MIN_REMOTE_ENTRIES, RELAY_STALLED_TOR_FAILED_WAVE_THRESHOLD,
};
use ed25519_dalek::SigningKey;

const NOW: i64 = 1_700_000_000;
const CELL: &str = "u4pruy";

fn id(n: u64) -> String {
    format!("{n:064x}")
}

fn event(n: u64, author: u64, kind: u32, tags: &[&[&str]], content: &str, at: i64) -> NostrEvent {
    let tags = tags
        .iter()
        .map(|t| t.iter().map(|s| s.to_string()).collect())
        .collect();
    let mut e = NostrEvent::new(id(author), at, kind, tags, content);
    e.id = id(n);
    e
}

#[test]
fn c4_place_feed_reaction_toggle_never_mixes_own_identities() {
    let mut s = PlaceFeedSession::new();
    s.open_place(CELL, None, false, false, false).unwrap();

    let pk_cell = id(10);
    let pk_pub = id(20);
    s.set_own_identities(CELL, &[(pk_cell.clone(), CELL.into())], Some(&pk_pub));

    let root = event(1, 99, 1, &[&["g", CELL]], "hello", NOW);
    assert!(
        s.ingest_verified_event(&root, true, false, false, NOW)
            .accepted
    );

    let root_id = id(1);
    let r_cell = event(101, 10, 7, &[&["g", CELL], &["e", &root_id]], "👍", NOW + 1);
    let r_pub = event(102, 20, 7, &[&["g", CELL], &["e", &root_id]], "👍", NOW + 2);
    assert!(
        s.ingest_verified_event(&r_cell, true, false, false, NOW)
            .accepted
    );
    assert!(
        s.ingest_verified_event(&r_pub, true, false, false, NOW)
            .accepted
    );

    // Toggle chooses pk_cell (own_place_pubkey) and must NEVER include pk_pub's event ID!
    let action = s
        .plan_reaction_toggle("👍", &root_id, CELL, &pk_cell, Some(&pk_pub))
        .unwrap();
    match action {
        PlaceFeedReactionToggleAction::Remove {
            actor_pubkey,
            reaction_event_ids,
            ..
        } => {
            assert_eq!(actor_pubkey, pk_cell);
            assert_eq!(reaction_event_ids, vec![id(101)]);
            assert!(!reaction_event_ids.contains(&id(102)));
        }
        other => panic!("expected Remove for pk_cell, got {other:?}"),
    }

    // Switching own identity so pk_cell isn't active only targets pk_pub's reaction.
    s.set_own_identities(CELL, &[], Some(&pk_pub));
    let action2 = s
        .plan_reaction_toggle("👍", &root_id, CELL, &id(999), Some(&pk_pub))
        .unwrap();
    match action2 {
        PlaceFeedReactionToggleAction::Remove {
            actor_pubkey,
            reaction_event_ids,
            ..
        } => {
            assert_eq!(actor_pubkey, pk_pub);
            assert_eq!(reaction_event_ids, vec![id(102)]);
            assert!(!reaction_event_ids.contains(&id(101)));
        }
        other => panic!("expected Remove for pk_pub, got {other:?}"),
    }
}

#[test]
fn m21_place_feed_swept_orphan_replies_can_be_replayed_when_root_arrives() {
    let mut s = PlaceFeedSession::new();
    s.open_place(CELL, None, false, false, false).unwrap();

    // Queue 200 honest orphan replies, then flood with 1,000 unrelated orphan roots so
    // sweeps definitely evict a large fraction of the honest orphan replies.
    let mut early_replies = Vec::new();
    for i in 0..200u64 {
        let r = id(1_000 + i);
        let rep = event(
            50_000 + i,
            7,
            1,
            &[&["g", CELL], &["e", &r, "", "root"]],
            "early reply",
            NOW,
        );
        assert!(
            s.ingest_verified_event(&rep, true, false, false, NOW)
                .accepted
        );
        early_replies.push((1_000 + i, rep));
    }

    for i in 0..1_000u64 {
        let r = id(20_000 + i);
        let flood_reply = event(
            60_000 + i,
            8,
            1,
            &[&["g", CELL], &["e", &r, "", "root"]],
            "flood",
            NOW + 1 + i as i64,
        );
        s.ingest_verified_event(&flood_reply, true, false, false, NOW + 1 + i as i64);
    }

    let snap_before = s.snapshot();
    let swept_count = early_replies
        .iter()
        .filter(|(root_n, _)| !snap_before.replies_by_root_id.contains_key(&id(*root_n)))
        .count();
    assert!(
        swept_count > 0,
        "expected orphan sweep to evict some early replies"
    );

    // Now the real roots arrive and all 200 replies are replayed: EVERY swept reply must be
    // accepted again (not permanently blocked by stale note_ids)!
    for (root_n, rep) in &early_replies {
        let root = event(*root_n, 9, 1, &[&["g", CELL]], "root note", NOW + 2_000);
        s.ingest_verified_event(&root, true, false, false, NOW + 2_000);
        s.ingest_verified_event(rep, true, false, false, NOW + 2_001);
    }
    let snap_after = s.snapshot();
    let missing = early_replies
        .iter()
        .filter(|(root_n, _)| {
            snap_after
                .replies_by_root_id
                .get(&id(*root_n))
                .is_none_or(Vec::is_empty)
        })
        .count();
    assert_eq!(missing, 0, "swept orphan replies should replay cleanly");
}

#[test]
fn h11_favorite_control_blocks_signing_key_hijack_and_enforces_ble_guards() {
    let local_noise = [0x11u8; 32];
    let victim_noise = [0x22u8; 32];
    let alice_nostr = generate_keypair().unwrap();
    let mallory_nostr = generate_keypair().unwrap();
    let mallory_priv: [u8; 32] = hex::decode(&mallory_nostr.private_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let mallory_pub: [u8; 32] = hex::decode(&mallory_nostr.public_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let mallory_npub = encode_npub(&mallory_pub).unwrap();
    let alice_pub: [u8; 32] = hex::decode(&alice_nostr.public_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let alice_npub = encode_npub(&alice_pub).unwrap();

    let mallory_ed_seed = [0xAAu8; 32];
    let mallory_sign_pub = SigningKey::from_bytes(&mallory_ed_seed)
        .verifying_key()
        .to_bytes();
    let victim_pinned_sign = SigningKey::from_bytes(&[0xBBu8; 32])
        .verifying_key()
        .to_bytes();

    // Mallory signs a valid favorite control binding her npub & signing key to victim_noise.
    let schnorr =
        friend_invite_sign_binding(&mallory_priv, &victim_noise, &mallory_sign_pub).unwrap();
    let co = friend_invite_sign_ed25519_binding(
        &mallory_ed_seed,
        &victim_noise,
        &mallory_sign_pub,
        &mallory_npub,
    )
    .unwrap();
    let signed_by_mallory = encode_signed_favorite_control(
        &mallory_npub,
        &victim_noise,
        &mallory_sign_pub,
        &schnorr,
        Some(&co),
        false,
    )
    .unwrap();

    // 1. NostrAccountDm: target noise key already bound to alice_npub -> Mallory's signed proof
    //    must NOT pin Mallory's signing key or return verified_signing_public_key.
    let input_differs = FavoriteControlAdmissionInput {
        content: signed_by_mallory.clone(),
        transport: FavoriteControlTransport::NostrAccountDm {
            authenticated_sender_pubkey_hex: mallory_nostr.public_key_hex.clone(),
            resolved_noise_public_key: Some(victim_noise),
        },
        local_noise_public_key: local_noise,
        is_sender_blocked: false,
        stores_loaded: true,
        existing_npub_owner_noise_key: None,
        existing_stored_nostr_pubkey_for_target: Some(alice_npub),
        is_locally_known_contact: true,
        pinned_signing_key: None,
        authenticated_noise_signing_key: None,
    };
    match evaluate_inbound_favorite_control(&input_differs) {
        FavoriteControlAdmission::Admit {
            bind_nostr_npub,
            verified_signing_public_key,
            pin_signing_key,
            ..
        } => {
            assert_eq!(bind_nostr_npub, None);
            assert_eq!(verified_signing_public_key, None);
            assert!(!pin_signing_key);
        }
        other => panic!("unexpected decision: {other:?}"),
    }

    // 2. Malformed existing_stored_nostr_pubkey_for_target fails closed (treated as differing).
    let mut input_malformed_stored = input_differs.clone();
    input_malformed_stored.existing_stored_nostr_pubkey_for_target = Some("not-a-key".into());
    match evaluate_inbound_favorite_control(&input_malformed_stored) {
        FavoriteControlAdmission::Admit {
            bind_nostr_npub,
            verified_signing_public_key,
            pin_signing_key,
            ..
        } => {
            assert_eq!(bind_nostr_npub, None);
            assert_eq!(verified_signing_public_key, None);
            assert!(!pin_signing_key);
        }
        other => panic!("unexpected decision: {other:?}"),
    }

    // 3. BleMesh: stores_loaded == false must reject!
    let mut ble_input = FavoriteControlAdmissionInput {
        content: signed_by_mallory,
        transport: FavoriteControlTransport::BleMesh {
            sender_noise_public_key: victim_noise,
        },
        local_noise_public_key: local_noise,
        is_sender_blocked: false,
        stores_loaded: false,
        existing_npub_owner_noise_key: None,
        existing_stored_nostr_pubkey_for_target: None,
        is_locally_known_contact: false,
        pinned_signing_key: None,
        authenticated_noise_signing_key: None,
    };
    assert_eq!(
        evaluate_inbound_favorite_control(&ble_input),
        FavoriteControlAdmission::Reject {
            reason: FavoriteControlRejectReason::StoresNotLoaded,
        }
    );

    // 4. BleMesh: mismatched pinned_signing_key suppresses binding and pinning!
    ble_input.stores_loaded = true;
    ble_input.pinned_signing_key = Some(victim_pinned_sign);
    match evaluate_inbound_favorite_control(&ble_input) {
        FavoriteControlAdmission::Admit {
            bind_nostr_npub,
            verified_signing_public_key,
            pin_signing_key,
            ..
        } => {
            assert_eq!(bind_nostr_npub, None);
            assert_eq!(verified_signing_public_key, None);
            assert!(!pin_signing_key);
        }
        other => panic!("unexpected BLE pinned mismatch decision: {other:?}"),
    }
}

#[test]
fn h12_relay_directory_defeats_ship_of_theseus_hold_bypass_and_nan_retention() {
    let policy = RelayDirectoryValidationPolicy::live_remote();
    let n = RELAY_DIRECTORY_MIN_REMOTE_ENTRIES; // 50
    let make_csv = |names: &[String]| -> Vec<u8> {
        let mut s = String::from("Relay URL,Latitude,Longitude\n");
        for (i, host) in names.iter().enumerate() {
            s.push_str(&format!("{host},{}.0,{}.0\n", i % 60, i % 120));
        }
        s.into_bytes()
    };

    let base_names: Vec<String> = (0..n).map(|i| format!("base-{i}.example.org")).collect();
    let baseline = validate_relay_directory_csv(&make_csv(&base_names), &policy, None).unwrap();

    // L0: disjoint from baseline.
    let l0_names: Vec<String> = (0..n).map(|i| format!("l0-{i}.example.org")).collect();
    // L1: 50% L0 + 50% E1 (identical coordinates for kept entries).
    let mut l1_names = Vec::with_capacity(n);
    l1_names.extend_from_slice(&l0_names[..n / 2]);
    for i in n / 2..n {
        l1_names.push(format!("e1-{i}.example.org"));
    }
    // L2: 0% L0 + 50% E1 + 50% E2.
    let mut l2_names = Vec::with_capacity(n);
    for i in 0..n / 2 {
        l2_names.push(format!("e2-{i}.example.org"));
    }
    l2_names.extend_from_slice(&l1_names[n / 2..]);

    let t0 = 1_700_000_000_000i64;
    let hold_ms = 3 * 86_400 * 1_000i64;

    // Step 1: L0 held at t0.
    let d0 = decide_remote_relay_directory_csv(
        &make_csv(&l0_names),
        &policy,
        std::slice::from_ref(&baseline),
        None,
        t0,
        hold_ms,
    );
    let held0 = match d0 {
        RemoteRelayDirectoryDecision::Hold { relays, since_ms } => {
            assert_eq!(since_ms, t0);
            HeldRelayDirectory { relays, since_ms }
        }
        other => panic!("expected Hold for L0, got {other:?}"),
    };

    // Step 2: L1 at t0 + hold_ms - 1000 keeps original anchor L0 (NOT mutating held list to L1!).
    let d1 = decide_remote_relay_directory_csv(
        &make_csv(&l1_names),
        &policy,
        std::slice::from_ref(&baseline),
        Some(&held0),
        t0 + hold_ms - 1_000,
        hold_ms,
    );
    let held1 = match d1 {
        RemoteRelayDirectoryDecision::Hold { relays, since_ms } => {
            assert_eq!(since_ms, t0);
            assert_eq!(relays, held0.relays);
            HeldRelayDirectory { relays, since_ms }
        }
        other => panic!("expected Hold preserving L0 anchor, got {other:?}"),
    };

    // Step 3: L2 at t0 + hold_ms has 0% overlap with L0 -> MUST reset hold timer, NOT Accept!
    let d2 = decide_remote_relay_directory_csv(
        &make_csv(&l2_names),
        &policy,
        std::slice::from_ref(&baseline),
        Some(&held1),
        t0 + hold_ms,
        hold_ms,
    );
    match d2 {
        RemoteRelayDirectoryDecision::Hold { since_ms, .. } => {
            assert_eq!(since_ms, t0 + hold_ms);
        }
        other => panic!("expected Hold reset for drifted L2, got {other:?}"),
    }

    // meets_retention_threshold fails closed on NaN/Infinity and deduplicates parsed entries.
    assert!(!meets_retention_threshold(&baseline, &baseline, f64::NAN));
    assert!(!meets_retention_threshold(
        &baseline,
        &baseline,
        f64::INFINITY
    ));
    let dup_single = vec![baseline[0].clone(); baseline.len()];
    assert!(!meets_retention_threshold(&dup_single, &baseline, 0.5));
}

#[test]
fn h15_and_m20_url_and_onion_trailing_dot_hardening() {
    // Trailing-dot .onion. must be blocked when Tor is disabled!
    let allowed = filter_allowed_relays(
        &[
            "ws://abcdef.onion.".into(),
            "wss://abcdef.onion.".into(),
            "wss://relay.damus.io".into(),
        ],
        &["WSS://RELAY.DAMUS.IO/".into()],
        true,
        false,
    );
    assert_eq!(allowed, vec!["wss://relay.damus.io"]);

    // Trailing-dot .onion. is allowed when Tor IS enabled.
    let allowed_tor = filter_allowed_relays(&["ws://abcdef.onion.".into()], &[], true, true);
    assert_eq!(allowed_tor, vec!["ws://abcdef.onion."]);

    // Backslash authority delimiter, scheme-less ://, and port 0 rejected in relay & HTTPS validators.
    assert!(normalize_relay_url("wss://134744072\\a.b", None).is_none());
    assert!(normalize_relay_url("wss://relay.example.com:0", None).is_none());
    assert!(normalize_relay_url("://relay.example.com", Some("wss")).is_none());
    assert!(validate_remote_https_url_with_options("https://134744072\\a.b", false).is_none());
    assert!(
        validate_remote_https_url_with_options("https://media.example.com:0/a", false).is_none()
    );

    // Push & Blossom base URLs reject query and fragment.
    assert!(validate_push_gateway_url("https://push.example.com?foo=1", false).is_none());
    assert!(validate_push_gateway_url("https://push.example.com#frag", false).is_none());
    assert!(resolve_blossom_upload_targets(
        Some("https://blossom.example.com?q=1"),
        BlossomMediaPool::EncryptedBlob,
        false
    )
    .is_err());
    assert!(resolve_blossom_upload_targets(
        Some("https://blossom.example.com#frag"),
        BlossomMediaPool::EncryptedBlob,
        false
    )
    .is_err());
}

#[test]
fn m1_m2_m4_m19_push_overflow_utf8_slice_jitter_and_legacy_v2_classification() {
    // M-1: u32::MAX string length in push binary metadata rejects cleanly (no overflow/panic).
    let mut bad_push = vec![1u8]; // version 1
    bad_push.extend_from_slice(&0xFFFF_FFF8u32.to_be_bytes());
    bad_push.extend_from_slice(&[0u8; 32]);
    assert!(decode_push_binary_metadata(&bad_push).is_none());

    // M-2: Non-ASCII sender_pubkey spanning byte 16 must not panic.
    let ctx = NostrDmInboundContext::account(id(2), NOW);
    let fake_unaligned = DecryptedPrivateMessage {
        content: "hello".into(),
        sender_pubkey: "a🔥🔥🔥🔥🔥".into(), // byte 16 is mid-char!
        timestamp: NOW,
        format: EnvelopeFormat::Nip44V2,
        rumor_id: id(1),
        rumor_tags: vec![],
    };
    let _ = classify_decrypted_dm(&fake_unaligned, &ctx);

    // M-19: LegacyV2 plain DM must NOT classify as StandardNip17Plaintext.
    let legacy_plain = DecryptedPrivateMessage {
        content: "plain text over legacy v2".into(),
        sender_pubkey: id(1),
        timestamp: NOW,
        format: EnvelopeFormat::LegacyV2,
        rumor_id: id(3),
        rumor_tags: vec![vec!["p".into(), id(2)]],
    };
    assert_eq!(
        classify_decrypted_dm(&legacy_plain, &ctx),
        NostrDmInboundAction::Drop(NostrDmDropReason::InvalidEmbeddedPayload)
    );

    // M-4: SymmetricJitter with huge max_jitter_secs > i64::MAX / 2 does not panic.
    let alice = generate_keypair().unwrap();
    let bob = generate_keypair().unwrap();
    let ev = create_private_message_configured(
        "hi",
        &bob.public_key_hex,
        &alice.private_key_hex,
        &PrivateMessageOptions {
            format: EnvelopeFormat::Nip44V2,
            extra_rumor_tags: vec![],
            wrap_recipient_pubkey_hex: None,
            rumor_created_at: NOW,
            now_unix_secs: NOW,
            timestamp_randomization: Some(TimestampRandomization::SymmetricJitter {
                max_jitter_secs: i64::MAX,
            }),
            include_legacy_recipient_p_tag: false,
            max_legacy_ciphertext_bytes: 87_472,
        },
    )
    .unwrap();
    assert_eq!(ev.kind, 1059);

    // Sanity check create_bitchat_private_message still works.
    let _ = create_bitchat_private_message(
        "bitchat1:test",
        &bob.public_key_hex,
        &alice.private_key_hex,
        EnvelopeFormat::Nip44V2,
        NOW,
        NOW,
        60,
        87_472,
    )
    .unwrap();
}

#[test]
fn m18_geohash_scoped_alias_never_folds_into_favorite_contact() {
    let fav_noise = [0x42u8; 32];
    let fav_nostr = id(77);
    let geo_alias = geodm_conversation_key(&fav_nostr, "u4pru");
    let bare_alias = format!("nostr_{}", &fav_nostr[..16]);
    assert_ne!(geo_alias, bare_alias);

    let snap = ContactResolutionSnapshot {
        favorites: vec![ContactFavoriteBinding {
            peer_noise_public_key: fav_noise.to_vec(),
            peer_nostr_public_key: Some(fav_nostr.clone()),
            peer_nickname: Some("Alice".into()),
            is_favorite: true,
            they_favorited_us: true,
        }],
        geohash_pubkeys_by_alias: HashMap::from([(geo_alias.clone(), fav_nostr.clone())]),
        ..Default::default()
    };

    let resolved = resolve_contact(&geo_alias, &snap);
    assert_eq!(resolved.conversation_id, geo_alias);
    assert!(resolved.fingerprint.is_none());
    assert!(resolved.noise_public_key.is_none());
    assert!(!resolved.is_favorite);
    assert!(!resolved.aliases.contains(&bare_alias));
    assert!(resolved.aliases.contains(&geo_alias));
}

#[test]
fn m21_and_m22_queue_home_feed_admission_and_clock_setback() {
    // HomeFeedSession::mark_deleted removes replies and FIFO-evicts deleted IDs at cap.
    let mut home = HomeFeedSession::new();
    home.update_sources(&["u4pruy".into()], &[id(9)], &BTreeMap::new(), None);
    let root_id = id(1);
    let reply_id = id(2);
    assert!(home.ingest_following_event(&event(1, 9, 1, &[], "root", NOW), NOW));
    assert!(home.ingest_following_event(
        &event(2, 9, 1, &[&["e", &root_id, "", "root"]], "reply", NOW + 1),
        NOW + 1,
    ));
    assert_eq!(home.following_replies_for(&root_id).len(), 1);
    home.mark_deleted(&reply_id);
    assert!(home.following_replies_for(&root_id).is_empty());

    // Push > 500 deletions: oldest evicted FIFO, recent deletion stays remembered (not wiped).
    for i in 100..620u64 {
        home.mark_deleted(&id(i));
    }
    // Latest tombstone (id 619) must still block re-ingestion!
    assert!(!home.ingest_following_event(&event(619, 9, 1, &[], "replayed", NOW + 2), NOW + 2,));

    // PendingEventQueue::requeue_write prunes expired before coalescing and preserves flags.
    let mut q = PendingEventQueue::new(4, 3);
    let ev1 = event(1, 1, 1, &[], "payload", NOW);
    q.enqueue(
        ev1.clone(),
        &["r1".into()],
        None,
        None,
        false,
        None,
        1_000,
        Some(500), // expires at 1_500
    );
    q.record_in_flight_write(
        ev1.clone(),
        "{}".into(),
        "r2",
        1,
        true, // requires_location_authorization
        1_000,
        Some(10_000), // expires at 11_000
        0,
    );
    // At t = 2_000, existing entry for r1 is expired! Requeue must NOT coalesce into expired entry.
    assert_eq!(
        q.requeue_in_flight_for_connection("r2", 1, true, true, 2_000),
        1
    );
    let (due_r2, _) = q.pending_for_relay("r2", 2_000);
    assert_eq!(due_r2.len(), 1);
    assert!(due_r2[0].requires_location_authorization);

    // SubscriptionScopedInboundGate: monotonic generations never reset to 1 after 2048-entry prune.
    let mut sub_gate = SubscriptionScopedInboundGate::new();
    let g_first = sub_gate.register_subscription("sub-0".into(), "ctx".into(), vec!["r".into()]);
    assert_eq!(g_first, 1);
    sub_gate.remove_subscription("sub-0");
    for i in 1..2_100u64 {
        let sub = format!("sub-{i}");
        sub_gate.register_subscription(sub.clone(), "ctx".into(), vec!["r".into()]);
        sub_gate.remove_subscription(&sub);
    }
    let g_after_prune =
        sub_gate.register_subscription("sub-0".into(), "ctx".into(), vec!["r".into()]);
    assert!(g_after_prune > 1);
    sub_gate.reset_all();
    assert_eq!(
        sub_gate.precheck("sub-0", &id(1), "ctx", "r"),
        ScopedInboundPrecheck::StaleSubscription
    );

    // RelayQuarantineTracker: sub-threshold strikes reset healthy connected_at_ms clock.
    let mut qt = RelayQuarantineTracker::new(RelayQuarantineConfig {
        strike_threshold: 2,
        strike_window_ms: 60_000,
        cooldown_ladder_ms: vec![60_000, 120_000],
        healthy_reset_ms: 100_000,
    });
    let r = "wss://flaky.example.org";
    qt.record_invalid_signature_strike(r, 1_000);
    assert!(matches!(
        qt.record_invalid_signature_strike(r, 2_000),
        RelayStrikeOutcome::Quarantined {
            escalation_count: 1,
            ..
        }
    ));
    qt.on_connected(r, 70_000);
    // Single sub-threshold strike at 150_000 resets connected_at_ms so 180_000 is NOT 100s clean.
    qt.record_invalid_signature_strike(r, 150_000);
    qt.on_verified_activity(r, 180_000);
    // Wait past strike window (60s), then 2 strikes -> escalation should be 2 (not reset to 1)!
    qt.record_invalid_signature_strike(r, 220_000);
    assert_eq!(
        qt.record_invalid_signature_strike(r, 221_000),
        RelayStrikeOutcome::Quarantined {
            cooldown_ms: 120_000,
            cooldown_until_ms: 341_000,
            escalation_count: 2,
        }
    );

    // M-22: Clock rollback unblocks permanently-failed backoff and Tor restart cooldown.
    let policy = RelayBackoffPolicy::default();
    assert!(!policy.is_permanently_failed(10, None, Some(2_000_000), 1_000_000, false));

    let mut tor = TorFailureWaveTracker::new();
    for _ in 0..RELAY_STALLED_TOR_FAILED_WAVE_THRESHOLD {
        let _ = tor.on_standing_dm_pool_failed("p1", 1, true, true, 2_000_000);
    }
    // After clock rollback (1_000_000 < 2_000_000), another full wave sequence triggers restart instead of wedging!
    let mut last_decision = TorWaveDecision::None;
    for _ in 0..RELAY_STALLED_TOR_FAILED_WAVE_THRESHOLD {
        last_decision = tor.on_standing_dm_pool_failed("p1", 1, true, true, 1_000_000);
    }
    assert_eq!(last_decision, TorWaveDecision::RotateCircuitAndRestartTor);
}

#[test]
fn low_severity_nostr_edge_cases_l9_and_l10() {
    use bitchat_nostr::{
        canonical_directory_relay_url, encode_group_payload_for_nostr,
        encrypt_legacy_v2_with_nonce, NostrProfileCache, PlaceFeedSession,
        MAX_EMBEDDED_BITCHAT_DECODED_BYTES,
    };

    // L-9a: encrypt_legacy_v2 rejects empty plaintext (matching decrypt_legacy_v2).
    let a = generate_keypair().unwrap();
    let b = generate_keypair().unwrap();
    let a_priv = hex::decode(&a.private_key_hex).unwrap();
    let b_pub = hex::decode(&b.public_key_hex).unwrap();
    assert!(encrypt_legacy_v2_with_nonce("", &a_priv, &b_pub, &[0x11; 24]).is_err());

    // L-9b: canonical_directory_relay_url strips fragment BEFORE splitting query (`#frag?q=1`).
    assert_eq!(
        canonical_directory_relay_url("wss://relay.example.com/#frag?q=1"),
        "wss://relay.example.com"
    );
    assert_eq!(
        canonical_directory_relay_url("wss://relay.example.com/path#frag?q=1"),
        "wss://relay.example.com/path"
    );
    assert_eq!(
        canonical_directory_relay_url("wss://relay.example.com/path?a=1#frag"),
        "wss://relay.example.com/path?a=1"
    );

    // L-9c: encode_group_payload_for_nostr rejects incompressible payloads whose framed packet
    // exceeds MAX_EMBEDDED_BITCHAT_DECODED_BYTES (which decode_embedded_bitchat would reject).
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let too_big_after_framing: Vec<u8> = (0..MAX_EMBEDDED_BITCHAT_DECODED_BYTES)
        .map(|_| {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
        })
        .collect();
    assert!(encode_group_payload_for_nostr(
        0x32,
        &too_big_after_framing,
        "1122334455667788",
        None,
        1_700_000_000_000,
    )
    .is_err());

    // L-10a: NostrProfileCache repeated cooldown refreshes keep internal order deque bounded.
    let mut cache = NostrProfileCache::new();
    let pk = a.public_key_hex.clone();
    for step in 0..3_000i64 {
        let batch = cache.plan_fetch_batch(std::slice::from_ref(&pk), 1_000 + step * 700);
        assert_eq!(batch.len(), 1);
    }
    // Re-query within cooldown still suppresses fetch cleanly.
    assert!(cache
        .plan_fetch_batch(&[pk], 1_000 + 2_999 * 700 + 10)
        .is_empty());

    // L-10b: PlaceFeedSession::record_optimistic_post_deleted clears reactions for the removed post.
    let mut feed = PlaceFeedSession::new();
    feed.open_place(CELL, None, false, false, false).unwrap();
    let place_pk = id(42);
    feed.set_own_identities(CELL, &[(place_pk, CELL.into())], None);
    let post = event(501, 42, 1, &[&["g", CELL]], "hello place", NOW);
    let post_id = post.id.clone();
    assert!(
        feed.ingest_verified_event(&post, true, false, false, NOW)
            .accepted
    );
    let react = event(502, 42, 7, &[&["g", CELL], &["e", &post_id]], "👍", NOW + 1);
    assert!(
        feed.ingest_verified_event(&react, true, false, false, NOW + 1)
            .accepted
    );
    assert!(!feed.reactions_for_post(&post_id).is_empty());
    assert!(feed.record_optimistic_post_deleted(&post_id));
    assert!(feed.reactions_for_post(&post_id).is_empty());
}
