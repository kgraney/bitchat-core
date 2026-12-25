use bitchat_nostr::{
    can_bind_nostr_identity_from_unauthenticated_channel, encode_npub,
    encode_signed_favorite_control, evaluate_inbound_favorite_control,
    evaluate_nostr_route_exchange_inbound, friend_invite_sign_binding,
    friend_invite_sign_ed25519_binding, generate_keypair, is_favorite_control_content,
    FavoriteControlAdmission, FavoriteControlAdmissionInput, FavoriteControlMessage,
    FavoriteControlRejectReason, FavoriteControlTransport, FavoriteNotificationQueue,
    FavoritesStore, FriendInvite, NostrPeerRouteStore, NostrRouteExchangeAdmission,
    UnauthenticatedBindingContext,
};
use ed25519_dalek::SigningKey;

fn make_identity(seed_byte: u8) -> ([u8; 32], [u8; 32], [u8; 32], String, String, [u8; 32]) {
    let kp = generate_keypair().unwrap();
    let nostr_priv: [u8; 32] = hex::decode(&kp.private_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let nostr_pub: [u8; 32] = hex::decode(&kp.public_key_hex).unwrap().try_into().unwrap();
    let npub = encode_npub(&nostr_pub).unwrap();
    let noise_pk = [seed_byte; 32];
    let ed_seed = [seed_byte.wrapping_add(100); 32];
    let ed_pk: [u8; 32] = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();
    (
        noise_pk,
        ed_pk,
        ed_seed,
        kp.private_key_hex.clone(),
        npub,
        nostr_priv,
    )
}

#[test]
fn favorite_control_strict_prefix_and_signed_payload_bounds() {
    let (noise_pk, ed_pk, ed_seed, _, npub, nostr_priv) = make_identity(0x11);
    let schnorr = friend_invite_sign_binding(&nostr_priv, &noise_pk, &ed_pk).unwrap();
    let ed_sig = friend_invite_sign_ed25519_binding(&ed_seed, &noise_pk, &ed_pk, &npub).unwrap();

    // Strict prefix rules: never misclassify prose starting with "[FAVORITED] ".
    assert!(is_favorite_control_content("[FAVORITED]"));
    assert!(is_favorite_control_content("[UNFAVORITED]"));
    assert!(is_favorite_control_content(&format!("[FAVORITED]:{npub}")));
    assert!(!is_favorite_control_content("[FAVORITED] hello world"));
    assert!(FavoriteControlMessage::parse("[FAVORITED] hello world").is_none());
    assert!(FavoriteControlMessage::parse("[UNFAVORITED] sorry").is_none());
    assert_eq!(FavoriteControlMessage::encode(true, None), "[FAVORITED]");
    assert_eq!(FavoriteControlMessage::encode(false, None), "[UNFAVORITED]");

    // BLE signed payload (no ed25519) is exactly 250 bytes (fits 255B legacy 0x01 TLV).
    let ble_payload =
        encode_signed_favorite_control(&npub, &noise_pk, &ed_pk, &schnorr, None, false).unwrap();
    assert_eq!(ble_payload.len(), 250);
    let parsed_ble = FavoriteControlMessage::parse(&ble_payload).unwrap();
    assert!(parsed_ble.has_verified_binding());
    assert!(!parsed_ble.has_verified_ed25519_binding());
    assert!(!parsed_ble.is_route_refresh);

    // Co-signed route-refresh payload carries both signatures and route-refresh flag.
    let refresh_payload =
        encode_signed_favorite_control(&npub, &noise_pk, &ed_pk, &schnorr, Some(&ed_sig), true)
            .unwrap();
    let parsed_refresh = FavoriteControlMessage::parse(&refresh_payload).unwrap();
    assert!(parsed_refresh.has_verified_ed25519_binding());
    assert!(parsed_refresh.is_route_refresh);

    // Duplicate or corrupt ed25519= token MUST reject the entire extended bundle (no silent downgrade).
    let bad_ed = format!("{ble_payload}:ed25519=AAAA");
    let parsed_bad = FavoriteControlMessage::parse(&bad_ed).unwrap();
    assert!(!parsed_bad.has_verified_binding());
    assert!(parsed_bad.npub.is_none());

    let dup_ed = format!(
        "{}:ed25519={}",
        encode_signed_favorite_control(&npub, &noise_pk, &ed_pk, &schnorr, Some(&ed_sig), false)
            .unwrap(),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    );
    let parsed_dup = FavoriteControlMessage::parse(&dup_ed).unwrap();
    assert!(!parsed_dup.has_verified_binding());
    assert!(parsed_dup.npub.is_none());
}

#[test]
fn friend_invite_url_qr_and_share_text_roundtrip() {
    let (noise_pk, ed_pk, ed_seed, nostr_priv_hex, npub, _) = make_identity(0x22);
    let invite = FriendInvite::create_signed(
        "  Alice Cooper  ",
        noise_pk,
        ed_pk,
        &nostr_priv_hex,
        Some(&ed_seed),
    )
    .unwrap();
    assert_eq!(invite.nickname, "Alice Cooper");
    assert_eq!(invite.nostr_npub, npub);
    assert!(invite.ed25519_binding_signature.is_some());

    // Universal fragment link, query link, and deep link QR all round-trip.
    let frag_url = invite.to_universal_url(true);
    assert!(frag_url.starts_with("https://bitchat.free/invite#v=1&n=Alice%20Cooper&"));
    assert_eq!(
        FriendInvite::parse_from_text(&frag_url),
        Some(invite.clone())
    );

    let query_url = invite.to_universal_url(false);
    assert!(query_url.starts_with("https://bitchat.free/invite?v=1&"));
    assert_eq!(
        FriendInvite::parse_from_text(&query_url),
        Some(invite.clone())
    );

    let qr_url = invite.to_deep_link_url();
    assert!(qr_url.starts_with("bitchat://invite?v=1&"));
    assert_eq!(FriendInvite::parse_from_text(&qr_url), Some(invite.clone()));

    // Wrapped in share text with BiDi controls, punctuation, and trailing anchor fragment.
    let pasted = format!("Add me on BitChat: \u{2068}({query_url}#source=sms).\u{2069}!");
    assert_eq!(FriendInvite::parse_from_text(&pasted), Some(invite.clone()));

    // Reject insecure http:// scheme and tampered signatures.
    let insecure = frag_url.replacen("https://", "http://", 1);
    assert!(FriendInvite::parse_from_text(&insecure).is_none());
    let tampered = format!("{frag_url}x");
    assert!(FriendInvite::parse_from_text(&tampered).is_none());
}

#[test]
fn inbound_favorite_admission_blocks_hijacking_and_spoofing() {
    let (local_nk, _, _, _, _, _) = make_identity(0x01);
    let (peer_nk, peer_sk, peer_ed_seed, peer_priv_hex, peer_npub, _) = make_identity(0x33);
    let (attacker_nk, _, _, _, attacker_npub, _) = make_identity(0x44);
    let peer_invite = FriendInvite::create_signed(
        "Peer",
        peer_nk,
        peer_sk,
        &peer_priv_hex,
        Some(&peer_ed_seed),
    )
    .unwrap();
    let peer_hex = peer_invite.nostr_pubkey_hex.clone();

    // 1. Geohash DMs can NEVER mutate account favorites.
    let geo = evaluate_inbound_favorite_control(&FavoriteControlAdmissionInput {
        content: format!("[FAVORITED]:{peer_npub}"),
        transport: FavoriteControlTransport::NostrGeohashDm,
        local_noise_public_key: local_nk,
        is_sender_blocked: false,
        stores_loaded: true,
        existing_npub_owner_noise_key: None,
        existing_stored_nostr_pubkey_for_target: None,
        is_locally_known_contact: false,
        pinned_signing_key: None,
        authenticated_noise_signing_key: None,
    });
    assert_eq!(
        geo,
        FavoriteControlAdmission::Reject {
            reason: FavoriteControlRejectReason::GeohashDmForbidden
        }
    );

    // 2. Nostr spoofed `[UNFAVORITED]:<victim_npub>` sent by attacker MUST be rejected.
    let (_, attacker_hex) = bitchat_nostr::normalize_nostr_pubkey(&attacker_npub)
        .map(|(h, n)| (n, h))
        .unwrap();
    let spoof = evaluate_inbound_favorite_control(&FavoriteControlAdmissionInput {
        content: format!("[UNFAVORITED]:{peer_npub}"),
        transport: FavoriteControlTransport::NostrAccountDm {
            authenticated_sender_pubkey_hex: attacker_hex.clone(),
            resolved_noise_public_key: Some(peer_nk),
        },
        local_noise_public_key: local_nk,
        is_sender_blocked: false,
        stores_loaded: true,
        existing_npub_owner_noise_key: None,
        existing_stored_nostr_pubkey_for_target: Some(peer_npub.clone()),
        is_locally_known_contact: true,
        pinned_signing_key: None,
        authenticated_noise_signing_key: None,
    });
    assert_eq!(
        spoof,
        FavoriteControlAdmission::Reject {
            reason: FavoriteControlRejectReason::NpubMismatchWithAuthenticatedSender
        }
    );

    // 3. BLE bare unsigned `[FAVORITED]:<npub>` records theyFavoritedUs but NEVER binds npub.
    let ble_unsigned = evaluate_inbound_favorite_control(&FavoriteControlAdmissionInput {
        content: format!("[FAVORITED]:{peer_npub}"),
        transport: FavoriteControlTransport::BleMesh {
            sender_noise_public_key: peer_nk,
        },
        local_noise_public_key: local_nk,
        is_sender_blocked: false,
        stores_loaded: true,
        existing_npub_owner_noise_key: None,
        existing_stored_nostr_pubkey_for_target: None,
        is_locally_known_contact: true,
        pinned_signing_key: None,
        authenticated_noise_signing_key: None,
    });
    assert_eq!(
        ble_unsigned,
        FavoriteControlAdmission::Admit {
            is_favorite: true,
            noise_public_key: peer_nk,
            bind_nostr_npub: None,
            verified_signing_public_key: None,
            pin_signing_key: false,
            authenticated_over_noise: true,
            should_send_delivered_ack: true,
        }
    );

    // 4. BLE signed `[FAVORITED]` (250B, no ed25519) binds peer's npub cleanly.
    let ble_signed_payload = peer_invite
        .to_favorite_acceptance_payload(false, false)
        .unwrap();
    let ble_signed = evaluate_inbound_favorite_control(&FavoriteControlAdmissionInput {
        content: ble_signed_payload,
        transport: FavoriteControlTransport::BleMesh {
            sender_noise_public_key: peer_nk,
        },
        local_noise_public_key: local_nk,
        is_sender_blocked: false,
        stores_loaded: true,
        existing_npub_owner_noise_key: None,
        existing_stored_nostr_pubkey_for_target: None,
        is_locally_known_contact: true,
        pinned_signing_key: None,
        authenticated_noise_signing_key: None,
    });
    assert_eq!(
        ble_signed,
        FavoriteControlAdmission::Admit {
            is_favorite: true,
            noise_public_key: peer_nk,
            bind_nostr_npub: Some(peer_npub.clone()),
            verified_signing_public_key: Some(peer_sk),
            pin_signing_key: false,
            authenticated_over_noise: true,
            should_send_delivered_ack: true,
        }
    );

    // 5. Anti-TOFU: locally known BLE-only contact CANNOT be bound over Nostr without verified
    //    Ed25519 co-signature matching Noise-authenticated signing key.
    let nostr_accept_no_ed = peer_invite
        .to_favorite_acceptance_payload(false, false)
        .unwrap();
    let tofu_blocked = evaluate_inbound_favorite_control(&FavoriteControlAdmissionInput {
        content: nostr_accept_no_ed,
        transport: FavoriteControlTransport::NostrAccountDm {
            authenticated_sender_pubkey_hex: peer_hex.clone(),
            resolved_noise_public_key: None,
        },
        local_noise_public_key: local_nk,
        is_sender_blocked: false,
        stores_loaded: true,
        existing_npub_owner_noise_key: None,
        existing_stored_nostr_pubkey_for_target: None,
        is_locally_known_contact: true,
        pinned_signing_key: None,
        authenticated_noise_signing_key: Some(peer_sk),
    });
    assert_eq!(
        tofu_blocked,
        FavoriteControlAdmission::Reject {
            reason: FavoriteControlRejectReason::UnverifiedIdentityBinding
        }
    );

    // With verified Ed25519 co-signature matching Noise-authenticated signing key, succeeds!
    let nostr_accept_with_ed = peer_invite
        .to_favorite_acceptance_payload(true, false)
        .unwrap();
    let tofu_allowed = evaluate_inbound_favorite_control(&FavoriteControlAdmissionInput {
        content: nostr_accept_with_ed.clone(),
        transport: FavoriteControlTransport::NostrAccountDm {
            authenticated_sender_pubkey_hex: peer_hex.clone(),
            resolved_noise_public_key: None,
        },
        local_noise_public_key: local_nk,
        is_sender_blocked: false,
        stores_loaded: true,
        existing_npub_owner_noise_key: None,
        existing_stored_nostr_pubkey_for_target: None,
        is_locally_known_contact: true,
        pinned_signing_key: None,
        authenticated_noise_signing_key: Some(peer_sk),
    });
    assert_eq!(
        tofu_allowed,
        FavoriteControlAdmission::Admit {
            is_favorite: true,
            noise_public_key: peer_nk,
            bind_nostr_npub: Some(peer_npub.clone()),
            verified_signing_public_key: Some(peer_sk),
            pin_signing_key: true,
            authenticated_over_noise: false,
            should_send_delivered_ack: false,
        }
    );

    // A contact whose signing key is already pinned keeps it, even against a validly signed payload.
    for (pinned, accepted) in [(Some(peer_sk), true), (Some([0x55; 32]), false)] {
        let outcome = evaluate_inbound_favorite_control(&FavoriteControlAdmissionInput {
            content: nostr_accept_with_ed.clone(),
            transport: FavoriteControlTransport::NostrAccountDm {
                authenticated_sender_pubkey_hex: peer_hex.clone(),
                resolved_noise_public_key: Some(peer_nk),
            },
            local_noise_public_key: local_nk,
            is_sender_blocked: false,
            stores_loaded: true,
            existing_npub_owner_noise_key: None,
            existing_stored_nostr_pubkey_for_target: None,
            is_locally_known_contact: true,
            pinned_signing_key: pinned,
            authenticated_noise_signing_key: None,
        });
        let FavoriteControlAdmission::Admit {
            pin_signing_key,
            verified_signing_public_key,
            ..
        } = outcome
        else {
            panic!("rejected: {outcome:?}");
        };
        assert_eq!(pin_signing_key, accepted);
        assert_eq!(verified_signing_public_key, accepted.then_some(peer_sk));
    }

    // 6. Nostr route exchange 0x22 admission.
    let rx_ok = evaluate_nostr_route_exchange_inbound(
        &peer_invite
            .to_favorite_acceptance_payload(true, true)
            .unwrap(),
        &peer_nk,
        &local_nk,
        true,
        true,
        false,
        None,
    );
    assert_eq!(
        rx_ok,
        NostrRouteExchangeAdmission::Admit {
            nostr_pubkey_hex: peer_hex,
            nostr_npub: peer_npub,
            signing_public_key: peer_sk,
            pin_signing_key: true,
            is_route_refresh: true,
        }
    );
    // Rejects when Stealth disables route exchange or npub owned by another peer.
    assert_eq!(
        evaluate_nostr_route_exchange_inbound(
            &nostr_accept_with_ed,
            &peer_nk,
            &local_nk,
            false,
            true,
            false,
            None,
        ),
        NostrRouteExchangeAdmission::Reject
    );
    assert_eq!(
        evaluate_nostr_route_exchange_inbound(
            &nostr_accept_with_ed,
            &peer_nk,
            &local_nk,
            true,
            true,
            false,
            Some(attacker_nk),
        ),
        NostrRouteExchangeAdmission::Reject
    );

    // 7. Unauthenticated channel check fails closed while stores are still loading.
    assert!(!can_bind_nostr_identity_from_unauthenticated_channel(
        &UnauthenticatedBindingContext {
            stores_loaded: false,
            local_noise_public_key: local_nk,
            candidate_noise_public_key: peer_nk,
            candidate_signing_public_key: peer_sk,
            candidate_nostr_npub: peer_invite.nostr_npub,
            has_verified_ed25519_binding: true,
            existing_npub_owner_noise_key: None,
            existing_stored_nostr_pubkey_for_noise_key: None,
            is_locally_known_contact: false,
            pinned_signing_key: None,
            authenticated_noise_signing_key: None,
        }
    ));
}

#[test]
fn favorites_store_fsm_route_store_and_notification_queue() {
    let (nk_a, _, _, _, npub_a, _) = make_identity(0x55);
    let (nk_b, _, _, _, npub_b, _) = make_identity(0x66);
    let (nk_c, _, _, _, npub_c, _) = make_identity(0x77);

    // FavoritesStore FSM: pruning, no phantom records, anti-hijack npub, JSON roundtrip.
    let mut store = FavoritesStore::new();
    assert!(!store.update_nostr_public_key(&nk_a, &npub_a, 100)); // no phantom record!
    assert!(store.is_empty());

    let rel_a = store.add_favorite(nk_a, "Alice", Some(&npub_a), 100);
    assert!(rel_a.is_favorite && !rel_a.is_mutual());
    // Preserves valid nickname against "Unknown" overwrite.
    let rel_a2 = store.add_favorite(nk_a, "Unknown", None, 200);
    assert_eq!(rel_a2.peer_nickname, "Alice");
    assert_eq!(
        rel_a2.peer_nostr_public_key.as_deref(),
        Some(npub_a.as_str())
    );

    // Peer B cannot steal npub_a.
    let rel_b = store.add_favorite(nk_b, "Bob", Some(&npub_a), 250);
    assert!(rel_b.peer_nostr_public_key.is_none());

    // Mutual transition & idempotent replay check.
    let upd1 = store.update_peer_favorited_us(nk_a, true, None, None, 300);
    assert!(upd1.state_changed);
    assert!(upd1.relationship.as_ref().unwrap().is_mutual());
    let upd2 = store.update_peer_favorited_us(nk_a, true, None, None, 310);
    assert!(!upd2.state_changed);

    // Removing favorite keeps record while they_favorited_us == true, then prunes once they unfavorite.
    let prev = store.remove_favorite(&nk_a, 400).unwrap();
    assert_eq!(prev.peer_nostr_public_key.as_deref(), Some(npub_a.as_str()));
    assert!(!store.is_favorite(&nk_a));
    assert!(store.get(&nk_a).is_some());
    let pruned = store.update_peer_favorited_us(nk_a, false, None, None, 450);
    assert!(pruned.state_changed);
    assert!(pruned.relationship.is_none());
    assert!(store.get(&nk_a).is_none());

    // JSON persistence roundtrip.
    store.establish_mutual_favorite(nk_a, "Alice", Some(&npub_a), 500);
    let json = store.to_json().unwrap();
    let restored = FavoritesStore::from_json(&json).unwrap();
    assert_eq!(restored.get(&nk_a), store.get(&nk_a));
    assert_eq!(
        restored
            .find_by_nostr_pubkey(&npub_a)
            .unwrap()
            .peer_noise_public_key,
        nk_a
    );

    // NostrPeerRouteStore: cap=2, anti-hijack, authenticated-only replacement & eviction.
    let mut routes = NostrPeerRouteStore::new(2);
    assert!(routes.upsert(nk_a, &npub_a, "Alice", 10, false));
    assert!(routes.upsert(nk_b, &npub_b, "Bob", 20, false));
    // Unauthenticated insert when full is rejected; cannot steal npub_a; cannot replace nk_a's npub.
    assert!(!routes.upsert(nk_c, &npub_c, "Carol", 30, false));
    assert!(!routes.upsert(nk_b, &npub_a, "Bob", 30, true));
    assert!(!routes.upsert(nk_a, &npub_c, "Alice", 30, false));
    // Authenticated over Noise CAN replace and CAN evict oldest when full.
    assert!(routes.upsert(nk_c, &npub_c, "Carol", 40, true));
    assert!(routes.route_for_noise_key(&nk_a).is_none()); // oldest evicted
    assert!(routes.route_for_noise_key(&nk_c).is_some());
    assert!(routes.upsert(nk_c, &npub_a, "Carol", 50, true)); // npub_a is now free & Noise-auth rotates
    let rjson = routes.to_json().unwrap();
    let rrestored = NostrPeerRouteStore::from_json(&rjson, 2).unwrap();
    assert_eq!(rrestored.len(), 2);

    // FavoriteNotificationQueue: SHA-256 short-ID alias coalescing, npub preservation on
    // fav->unfav (gated on same_sender), non-destructive peek/prune, and sender guard.
    let mut queue = FavoriteNotificationQueue::new();
    let full_a = hex::encode(nk_a);
    let fp_a = bitchat_wire::public_key_fingerprint_hex(&nk_a);
    let short_a = bitchat_wire::short_peer_id_hex(&nk_a);
    let contact_a = format!("contact_{fp_a}");
    let noise_a = format!("noise:{full_a}");
    assert_eq!(store.get(&nk_a).unwrap().short_peer_id(), short_a);
    assert_eq!(
        store
            .find_by_short_peer_id(&short_a)
            .unwrap()
            .peer_noise_public_key,
        nk_a
    );
    assert_eq!(
        routes
            .route_for_short_peer_id(&bitchat_wire::short_peer_id_hex(&nk_c))
            .unwrap()
            .peer_noise_public_key,
        nk_c
    );

    let sender_hex = bitchat_nostr::normalize_nostr_pubkey(&npub_b).unwrap().0;
    let other_sender_hex = bitchat_nostr::normalize_nostr_pubkey(&npub_c).unwrap().0;
    queue.enqueue(
        &full_a,
        true,
        Some(&npub_a),
        Some(&sender_hex),
        Some("[FAVORITED]:signed"),
    );
    // Peek works across full noise key, SHA-256 16-hex peer ID, contact_<fp>, and noise:<key>.
    assert!(queue.peek_for_peer(&short_a).is_some());
    assert!(queue.peek_for_peer(&contact_a).is_some());
    assert!(queue.peek_for_peer(&noise_a).is_some());

    // Coalesce via SHA-256 short alias to unfavorite: preserves cached npub, drops custom favorite payload.
    queue.enqueue(&short_a, false, None, Some(&sender_hex), None);
    assert_eq!(queue.len(), 1);
    // When local sender identity is temporarily unavailable (None), bound entry stays queued!
    assert!(queue.take_ready_for_peer(&contact_a, None).is_none());
    assert_eq!(queue.len(), 1);
    let ready = queue
        .take_ready_for_peer(&full_a, Some(&sender_hex))
        .unwrap();
    assert!(!ready.is_favorite);
    assert_eq!(ready.cached_nostr_npub.as_deref(), Some(npub_a.as_str()));
    assert!(ready.custom_favorite_payload.is_none());

    // Cross-identity enqueue does NOT inherit previous sender's cached_nostr_npub.
    queue.enqueue(&full_a, true, Some(&npub_a), Some(&sender_hex), None);
    queue.enqueue(&contact_a, false, None, Some(&other_sender_hex), None);
    let cross = queue
        .peek_for_peer(&short_a)
        .expect("coalesced under new sender");
    assert_eq!(cross.cached_nostr_npub, None);
    assert_eq!(queue.prune_mismatched_sender(&sender_hex), 1);
    assert!(queue.is_empty());

    // Drops entry if local sender identity rotated.
    queue.enqueue(&full_a, true, Some(&npub_a), Some(&sender_hex), None);
    assert!(queue
        .take_ready_for_peer(&full_a, Some(&other_sender_hex))
        .is_none());
    assert!(queue.is_empty());
}
