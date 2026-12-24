use bitchat_nostr::{
    create_nip17_self_copy_with_wire_mode, default_dm_relays, default_relay_scheme_for_host,
    event_verification_fingerprint, generate_keypair, nip44_conversation_key, AddCustomRelayError,
    BoundedRelayFrameQueue, CustomRelaySettings, NostrEvent, NostrFilter, ScopedInboundCommit,
    ScopedInboundPrecheck, SharedKeyCache, SubscriptionScopedInboundGate, MAX_CUSTOM_RELAYS,
    SUBSCRIPTION_DEDUP_MAX_ENTRIES, SUBSCRIPTION_DEDUP_TRIM_TARGET,
};

#[test]
fn nip17_self_copy_emits_bitchat_wire_tag() {
    let sender = generate_keypair().unwrap();
    let recipient = generate_keypair().unwrap();
    let wrapped = create_nip17_self_copy_with_wire_mode(
        "hello",
        &recipient.public_key_hex,
        &sender.private_key_hex,
        Some("mid-1"),
        Some("nip44-v2"),
        1_700_000_000,
    )
    .unwrap();
    assert_eq!(wrapped.kind, 1059);
    let decrypted =
        bitchat_nostr::decrypt_private_message(&wrapped, &sender.private_key_hex).unwrap();
    assert_eq!(decrypted.content, "hello");
    assert_eq!(decrypted.sender_pubkey, sender.public_key_hex);
}

#[test]
fn nostr_filter_named_constructors_and_verification_fingerprint() {
    let f1 = NostrFilter::gift_wraps_for("aa".repeat(32), Some(100), None);
    assert_eq!(f1.kinds, Some(vec![1059]));
    assert_eq!(f1.since, Some(100));
    assert_eq!(f1.tag_filters.get("p").unwrap(), &vec!["aa".repeat(32)]);

    let f2 = NostrFilter::geohash_ephemeral("9q8yy", Some(200), Some(50));
    assert_eq!(f2.kinds, Some(vec![20000, 20001]));
    assert_eq!(f2.limit, Some(50));

    let f3 = NostrFilter::geohash_notes(vec!["9q8yy".to_string()], None, Some(100));
    assert_eq!(f3.kinds, Some(vec![1]));

    let f4 = NostrFilter::geohash_feed(vec!["9q8yy".to_string()], None, Some(50));
    assert_eq!(f4.kinds, Some(vec![1, 7, 5]));

    let f5 = NostrFilter::author_notes(vec!["bb".repeat(32)], Some(10), Some(20));
    assert_eq!(f5.kinds, Some(vec![1]));

    let f6 = NostrFilter::author_profiles(vec!["bb".repeat(32)], None);
    assert_eq!(f6.kinds, Some(vec![0]));
    assert_eq!(f6.limit, Some(20));

    let f7 = NostrFilter::bridge_rendezvous(vec!["9q8y".to_string()], Some(300), Some(25));
    assert_eq!(f7.kinds, Some(vec![20000, 20001]));

    let f8 = NostrFilter::courier_drops(vec!["deadbeef".to_string()], Some(400), Some(40));
    assert_eq!(f8.kinds, Some(vec![1401]));
    assert_eq!(
        f8.tag_filters.get("x").unwrap(),
        &vec!["deadbeef".to_string()]
    );

    let ev_a = NostrEvent {
        id: "11".repeat(32),
        pubkey: "22".repeat(32),
        created_at: 100,
        kind: 1,
        tags: vec![vec!["g".into(), "9q8yy".into()]],
        content: "hi".into(),
        sig: Some("33".repeat(64)),
    };
    let mut ev_b = ev_a.clone();
    ev_b.content = "hi!".into();
    assert_eq!(
        event_verification_fingerprint(&ev_a),
        event_verification_fingerprint(&ev_a)
    );
    assert_ne!(
        event_verification_fingerprint(&ev_a),
        event_verification_fingerprint(&ev_b)
    );
}

#[test]
fn bounded_relay_frame_queue_and_subscription_scoped_inbound_gate() {
    let mut q = BoundedRelayFrameQueue::new(2, 10, 6);
    assert!(!q.enqueue("1234567".into())); // > 6B single frame cap
    assert_eq!(q.dropped_oversized(), 1);
    assert!(q.enqueue("aaaa".into()));
    assert!(q.enqueue("bbbb".into()));
    assert!(q.enqueue("cccc".into())); // evicts "aaaa"
    assert_eq!(q.dropped_overflow(), 1);
    assert_eq!(
        q.next_batch(4),
        vec!["bbbb".to_string(), "cccc".to_string()]
    );

    let mut gate = SubscriptionScopedInboundGate::new();
    gate.register_subscription("sub1".into(), "ctx1".into(), vec!["wss://r1".into()]);

    let fence = match gate.precheck("sub1", "ev1", "ctx1", "wss://r1") {
        ScopedInboundPrecheck::Proceed(f) => f,
        other => panic!("expected proceed, got {other:?}"),
    };
    // Removing & re-registering subscription bumps generation -> stale fence rejected!
    gate.remove_subscription("sub1");
    gate.register_subscription("sub1".into(), "ctx1".into(), vec!["wss://r1".into()]);
    assert_eq!(
        gate.record_verified("sub1", "ev1", "ctx1", "wss://r1", fence),
        ScopedInboundCommit::StaleSubscription
    );

    // Fresh precheck admits, duplicate is rejected, reset_all invalidates previous fence.
    let fence2 = match gate.precheck("sub1", "ev1", "ctx1", "wss://r1") {
        ScopedInboundPrecheck::Proceed(f) => f,
        other => panic!("expected proceed, got {other:?}"),
    };
    assert_eq!(
        gate.record_verified("sub1", "ev1", "ctx1", "wss://r1", fence2),
        ScopedInboundCommit::Admitted
    );
    assert_eq!(
        gate.precheck("sub1", "ev1", "ctx1", "wss://r1"),
        ScopedInboundPrecheck::Duplicate
    );

    // Trimming 4096 -> 3072.
    for i in 0..=SUBSCRIPTION_DEDUP_MAX_ENTRIES {
        let eid = format!("e-{i}");
        let f = match gate.precheck("sub1", &eid, "ctx1", "wss://r1") {
            ScopedInboundPrecheck::Proceed(f) => f,
            other => panic!("expected proceed, got {other:?}"),
        };
        assert_eq!(
            gate.record_verified("sub1", &eid, "ctx1", "wss://r1", f),
            ScopedInboundCommit::Admitted
        );
    }
    assert!(gate.seen_count() <= SUBSCRIPTION_DEDUP_MAX_ENTRIES);
    assert!(gate.seen_count() >= SUBSCRIPTION_DEDUP_TRIM_TARGET);
}

#[test]
fn custom_relay_settings_and_shared_key_cache_generation_fencing() {
    assert_eq!(default_relay_scheme_for_host("abc.onion"), "ws");
    assert_eq!(default_relay_scheme_for_host("relay.damus.io"), "wss");

    let mut settings = CustomRelaySettings::new();
    // Built-in default relays are rejected as AlreadyPresent.
    assert_eq!(
        settings.add_relay(&default_dm_relays()[0]),
        Err(AddCustomRelayError::AlreadyPresent)
    );
    for i in 0..MAX_CUSTOM_RELAYS {
        let added = settings
            .add_relay(&format!("relay{i}.example.com"))
            .expect("add custom");
        assert_eq!(added, format!("wss://relay{i}.example.com"));
    }
    // Duplicate check runs BEFORE limit check!
    assert_eq!(
        settings.add_relay("relay0.example.com"),
        Err(AddCustomRelayError::AlreadyPresent)
    );
    assert_eq!(
        settings.add_relay("relay99.example.com"),
        Err(AddCustomRelayError::LimitReached)
    );
    // Default publish_custom_relays_in_dm_list is false.
    assert_eq!(settings.effective_dm_relays(), default_dm_relays());
    settings.set_publish_custom_relays_in_dm_list(true);
    assert_eq!(
        settings.effective_dm_relays().len(),
        default_dm_relays().len() + MAX_CUSTOM_RELAYS
    );
    settings.reset_for_panic();
    assert!(settings.custom_relays().is_empty());
    assert!(!settings.publish_custom_relays_in_dm_list());

    // SharedKeyCache LRU eviction and panic-clear generation fence.
    let k1 = generate_keypair().unwrap();
    let k2 = generate_keypair().unwrap();
    let k3 = generate_keypair().unwrap();
    let p1 = hex::decode(&k1.private_key_hex).unwrap();
    let p2 = hex::decode(&k2.private_key_hex).unwrap();
    let u2 = hex::decode(&k2.public_key_hex).unwrap();
    let u3 = hex::decode(&k3.public_key_hex).unwrap();

    let mut cache = SharedKeyCache::new(2);
    let gen0 = cache.generation();
    let derived = nip44_conversation_key(&p1, &u2).unwrap();
    assert!(cache.insert_if_generation(gen0, &p1, &u2, derived));
    assert_eq!(cache.get(&p1, &u2), Some(derived));

    // Panic clear bumps generation -> stale off-lock insert fails!
    cache.clear();
    assert_ne!(cache.generation(), gen0);
    assert!(!cache.insert_if_generation(gen0, &p1, &u2, derived));
    assert!(cache.is_empty());

    // Fill to capacity=2, refresh first, insert third -> evicts second (LRU).
    let d12 = cache.get_or_derive(&p1, &u2).unwrap();
    let _d13 = cache.get_or_derive(&p1, &u3).unwrap();
    assert_eq!(cache.get(&p1, &u2), Some(d12));
    let _d23 = cache.get_or_derive(&p2, &u3).unwrap();
    assert_eq!(cache.len(), 2);
    assert!(cache.get(&p1, &u2).is_some());
    assert!(cache.get(&p1, &u3).is_none());

    // Blossom key-bound decrypted cache filenames never alias across distinct keys.
    let f1 = bitchat_nostr::blossom_decrypted_cache_filename(
        &"ab".repeat(32),
        "https://cdn.example/x",
        &"11".repeat(32),
        Some(".JPG"),
    );
    let f2 = bitchat_nostr::blossom_decrypted_cache_filename(
        &"ab".repeat(32),
        "https://cdn.example/x",
        &"22".repeat(32),
        Some("../etc/passwd"),
    );
    assert!(f1.starts_with("v2-") && f1.ends_with(".jpg"));
    assert!(f2.starts_with("v2-") && f2.ends_with(".etcpassw"));
    assert_ne!(f1, f2);
}
