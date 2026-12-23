use std::collections::BTreeMap;

use bitchat_nostr::{
    effective_reconnect_delay_ms, filter_allowed_relays, resolve_event_isolation_context,
    resolve_filter_isolation_context, stalled_tor_restart_cooldown_ms, EventKind, NostrEvent,
    NostrFilter, PendingEventQueue, PendingGiftWrapTracker, PublishConfirmationTracker,
    RelayBackoffPolicy, RelayDisconnectErrorKind, RelayEoseRegistry, RelayEoseTracker,
    RelayIsolationContext, RelayPoolKey, TorFailureWaveTracker, TorWaveDecision,
    RELAY_BACKGROUND_DEAD_BACKOFF_MS, RELAY_STALLED_TOR_RESTART_COOLDOWN_MS,
    RELAY_STALLED_TOR_RESTART_MAX_COOLDOWN_MS,
};

fn dummy_event(id: &str, kind: u32, tags: Vec<Vec<String>>) -> NostrEvent {
    NostrEvent {
        id: id.to_string(),
        pubkey: "a".repeat(64),
        created_at: 1_700_000_000,
        kind,
        tags,
        content: "hello".to_string(),
        sig: Some("b".repeat(128)),
    }
}

#[test]
fn publish_confirmation_tracker_android_and_ios_supersession_and_connect_rescue() {
    let mut tracker = PublishConfirmationTracker::new();
    let r1 = "wss://r1.example".to_string();
    let r2 = "wss://r2.example".to_string();
    let r3 = "wss://r3.example".to_string();

    // 1. Single accept reports once & ignores subsequent OK/timeout.
    let exp = tracker
        .expect("ev1", &[r1.clone(), r2.clone()], &[])
        .unwrap();
    assert_eq!(exp.superseded_token, None);
    let ok = tracker.on_answer("ev1", &r1, true, true).unwrap();
    assert!(ok.accepted && ok.token == exp.token);
    assert!(tracker.on_answer("ev1", &r2, true, true).is_none());
    assert!(tracker.on_timeout("ev1", Some(exp.token)).is_none());

    // 2. Fails once all relays refuse or disconnect; unknown relays/events ignored.
    let exp2 = tracker
        .expect("ev2", &[r1.clone(), r2.clone()], &[])
        .unwrap();
    assert!(tracker
        .on_answer("ev2", "wss://unknown.example", false, true)
        .is_none());
    assert!(tracker.on_answer("ev2", &r1, false, true).is_none());
    let gone = tracker.on_relay_gone(&r2);
    assert_eq!(gone.len(), 1);
    assert!(!gone[0].accepted && gone[0].token == exp2.token);

    // 3. Supersession protection: stale OK=false on same connected relay does not fail new attempt.
    let a1 = tracker
        .expect("ev3", std::slice::from_ref(&r1), &[])
        .unwrap();
    let a2 = tracker
        .expect("ev3", std::slice::from_ref(&r1), &[])
        .unwrap();
    assert_eq!(a2.superseded_token, Some(a1.token));
    // Stale negative from a1 only decrements count (2 -> 1); active a2 stays pending!
    assert!(tracker.on_answer("ev3", &r1, false, true).is_none());
    assert!(tracker.has_pending_for(&r1));
    // Now real OK=true resolves a2.
    let res = tracker.on_answer("ev3", &r1, true, true).unwrap();
    assert!(res.accepted && res.token == a2.token);

    // 4. Connecting relay rescues rejection on connected relay; post-OK fan-out skips duplicate callback.
    let a4 = tracker
        .expect("ev4", std::slice::from_ref(&r1), &[r2.clone(), r3.clone()])
        .unwrap();
    assert!(tracker.on_answer("ev4", &r1, false, true).is_none()); // r2 & r3 still connecting
    let flushes = tracker.on_relay_connected(&r2);
    assert_eq!(flushes.len(), 1);
    assert!(!flushes[0].already_confirmed);
    let ok4 = tracker.on_answer("ev4", &r2, true, true).unwrap();
    assert!(ok4.accepted && ok4.token == a4.token);
    // r3 connects later -> best-effort fan-out flagged already_confirmed, no second callback.
    let flushes3 = tracker.on_relay_connected(&r3);
    assert_eq!(flushes3.len(), 1);
    assert!(flushes3[0].already_confirmed);
    assert!(tracker.on_answer("ev4", &r3, true, true).is_none());

    // 5. Token-fenced timeout & fail_all idempotence.
    let a5 = tracker
        .expect("ev5", std::slice::from_ref(&r1), &[])
        .unwrap();
    assert!(tracker.on_timeout("ev5", Some(a5.token + 99)).is_none());
    let to5 = tracker.on_timeout("ev5", Some(a5.token)).unwrap();
    assert_eq!(to5.awaiting_relays, vec![r1.clone()]);
    let _ = tracker.expect("ev6", &[r1], &[]).unwrap();
    assert_eq!(tracker.fail_all().len(), 1);
    assert!(tracker.fail_all().is_empty());
}

#[test]
fn pending_event_queue_bounds_expiry_owners_privacy_and_in_flight_rescue() {
    let mut q = PendingEventQueue::new(2, 3);
    let r1 = "wss://r1.example".to_string();
    let r2 = "wss://r2.example".to_string();

    // Empty relay set rejected.
    let empty = q.enqueue(
        dummy_event("e0", 1, vec![]),
        &[],
        None,
        None,
        false,
        None,
        100,
        None,
    );
    assert!(empty.queue_id.is_none());

    // Inclusive expiry <= now rejected.
    let exp_now = q.enqueue(
        dummy_event("e_exp", 1, vec![]),
        std::slice::from_ref(&r1),
        None,
        None,
        false,
        None,
        100,
        Some(100),
    );
    assert!(exp_now.queue_id.is_none());

    // Duplicate signed event retains independent queue IDs & capacity evicts oldest.
    let q1 = q
        .enqueue(
            dummy_event("dup", 1, vec![]),
            &[r1.clone(), r2.clone()],
            None,
            Some(42),
            true,
            Some("geo".into()),
            100,
            Some(500),
        )
        .queue_id
        .unwrap();
    let q2 = q
        .enqueue(
            dummy_event("dup", 1, vec![]),
            std::slice::from_ref(&r1),
            None,
            None,
            false,
            Some("dm".into()),
            110,
            None,
        )
        .queue_id
        .unwrap();
    assert_ne!(q1, q2);
    let r3_res = q.enqueue(
        dummy_event("e3", 1, vec![]),
        std::slice::from_ref(&r2),
        None,
        Some(99),
        true,
        None,
        120,
        None,
    );
    assert_eq!(r3_res.dropped_queue_ids, vec![q1]); // capacity=2 evicted q1
    assert_eq!(r3_res.total_overflow_drops, 1);

    // Privacy purge drops live location events while keeping DM entry.
    let purged = q.remove_live_location_events();
    assert_eq!(purged, vec![r3_res.queue_id.unwrap()]);
    assert_eq!(q.len(130), 1);

    // remove_relay_for_owners and mark_delivered.
    assert!(q.mark_delivered(q2, &r1));
    assert_eq!(q.len(130), 0);

    // In-flight write rescue on disconnect & maxRetries=3 cap.
    let ev_f = dummy_event("ff1", 1, vec![]);
    let tok = q.record_in_flight_write(
        ev_f.clone(),
        "[\"EVENT\",{}]".into(),
        &r1,
        7,
        false,
        200,
        Some(1_000),
        2,
    );
    assert!(q.has_in_flight_for(&r1));
    assert!(q.finish_in_flight_write("ff1", &r1, tok, false, true, true, 250));
    let (pending, _) = q.pending_for_relay(&r1, 250);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].retry_count, 3);
    // Retrying once more exceeds max_retries=3 -> dropped.
    let tok2 = q.record_in_flight_write(
        ev_f,
        "[\"EVENT\",{}]".into(),
        &r1,
        7,
        false,
        200,
        Some(1_000),
        3,
    );
    assert!(!q.finish_in_flight_write("ff1", &r1, tok2, false, true, true, 260));
    // OK=true strips queued copy so it is never duplicated.
    let done_ids = q.resolve_fire_and_forget_ok("ff1", &r1, true);
    assert_eq!(done_ids.len(), 1);
    assert!(q.is_empty(260));
}

#[test]
fn eose_tracker_grace_and_tor_parked_target_retention() {
    let r1 = "wss://r1.example".to_string();
    let r2 = "wss://r2.example".to_string();

    // Tor-parked tracker keeps targets until first REQ write succeeds.
    let mut parked = RelayEoseTracker::new(&[r1.clone(), r2.clone()], 1, true, true);
    assert!(parked.mark_subscribed(&r1));
    parked.drop_relay(&r1);
    assert!(parked.awaiting_send.contains(&r1));
    assert!(!parked.is_complete());

    assert!(parked.mark_subscribed(&r1));
    assert!(parked.mark_subscribed(&r2));
    parked.mark_req_write_succeeded();
    assert!(parked.record_eose(&r1));
    assert!(!parked.is_complete());
    assert!(parked.consume_grace_schedule());
    assert!(!parked.consume_grace_schedule()); // scheduled at most once
    assert!(parked.record_eose(&r2));
    assert!(parked.is_complete());

    // Registry drop_relay detects newly completed subscriptions.
    let mut reg = RelayEoseRegistry::new();
    reg.register("sub1".into(), std::slice::from_ref(&r1), 1, true, false);
    assert!(reg.mark_subscribed("sub1", &r1));
    assert_eq!(reg.drop_relay(&r1), vec!["sub1".to_string()]);
}

#[test]
fn backoff_tor_waves_isolation_contexts_and_gift_wrap_tracker() {
    let policy = RelayBackoffPolicy::default();
    let low = policy.backoff_interval(1, 0.0);
    let mid = policy.backoff_interval(1, 0.5);
    let high = policy.backoff_interval(1, 1.0);
    assert!((low.jittered_ms - 800.0).abs() < 1e-6);
    assert!((mid.jittered_ms - 1000.0).abs() < 1e-6);
    assert!((high.jittered_ms - 1200.0).abs() < 1e-6);

    // BadServerResponse is permanent on clearnet but retriable over Tor; decays after 600s cooldown.
    assert!(policy.is_permanently_failed(
        1,
        Some(RelayDisconnectErrorKind::BadServerResponse),
        Some(1_000),
        2_000,
        false
    ));
    assert!(!policy.is_permanently_failed(
        1,
        Some(RelayDisconnectErrorKind::BadServerResponse),
        Some(1_000),
        2_000,
        true
    ));
    assert!(!policy.is_permanently_failed(
        10,
        Some(RelayDisconnectErrorKind::HostNotFound),
        Some(1_000),
        601_000,
        true
    ));

    // Background dead-relay floor and Tor stalled-restart doubling cap.
    assert_eq!(
        effective_reconnect_delay_ms(4, 0, true, true),
        RELAY_BACKGROUND_DEAD_BACKOFF_MS
    );
    assert_eq!(
        stalled_tor_restart_cooldown_ms(0),
        RELAY_STALLED_TOR_RESTART_COOLDOWN_MS
    );
    assert_eq!(
        stalled_tor_restart_cooldown_ms(1),
        RELAY_STALLED_TOR_RESTART_COOLDOWN_MS
    );
    assert_eq!(
        stalled_tor_restart_cooldown_ms(2),
        RELAY_STALLED_TOR_RESTART_COOLDOWN_MS * 2
    );
    assert_eq!(
        stalled_tor_restart_cooldown_ms(20),
        RELAY_STALLED_TOR_RESTART_MAX_COOLDOWN_MS
    );

    // Tor failure waves: wave 1 rotates circuit, wave 2 restarts Tor.
    let mut waves = TorFailureWaveTracker::new();
    assert_eq!(
        waves.on_standing_dm_pool_failed("wss://a", 2, true, true, 1_000),
        TorWaveDecision::None
    );
    assert_eq!(
        waves.on_standing_dm_pool_failed("wss://b", 2, true, true, 1_001),
        TorWaveDecision::RotateCircuit
    );
    assert_eq!(
        waves.on_standing_dm_pool_failed("wss://a", 2, true, true, 2_000),
        TorWaveDecision::None
    );
    assert_eq!(
        waves.on_standing_dm_pool_failed("wss://b", 2, true, true, 2_001),
        TorWaveDecision::RotateCircuitAndRestartTor
    );

    // Isolation contexts & RelayPoolKey pipeline_key.
    let courier_ev = dummy_event("c1", EventKind::CourierDrop.as_u32(), vec![]);
    assert_eq!(
        resolve_event_isolation_context(&courier_ev, None),
        RelayIsolationContext::NostrCourier
    );
    let geo_ev = dummy_event("g1", 20_000, vec![vec!["g".into(), "9Q8YY".into()]]);
    assert_eq!(
        resolve_event_isolation_context(&geo_ev, None),
        RelayIsolationContext::NostrGeo("9q8yy".into())
    );
    let feed_filter = NostrFilter {
        authors: Some(vec!["a".repeat(64)]),
        kinds: Some(vec![EventKind::TextNote.as_u32()]),
        tag_filters: BTreeMap::new(),
        ..NostrFilter::default()
    };
    assert_eq!(
        resolve_filter_isolation_context(&feed_filter, None),
        RelayIsolationContext::NostrFeed
    );

    let dm_pool = RelayPoolKey::new(
        "wss://relay.damus.io".into(),
        RelayIsolationContext::NostrDm,
    );
    let geo_pool = RelayPoolKey::new(
        "wss://relay.damus.io".into(),
        RelayIsolationContext::nostr_geo("9q8yy"),
    );
    assert_eq!(dm_pool.pipeline_key(), "wss://relay.damus.io");
    assert_eq!(
        geo_pool.pipeline_key(),
        "nostr-geo:9q8yy|wss://relay.damus.io"
    );

    // Onion relay filtered when Tor disabled.
    let filtered = filter_allowed_relays(
        &["wss://relay.damus.io".into(), "ws://abc.onion".into()],
        &["wss://relay.damus.io".into()],
        true,
        false,
    );
    assert_eq!(filtered, vec!["wss://relay.damus.io".to_string()]);

    // Gift-wrap tracker bounds & LRU refresh.
    let mut gw = PendingGiftWrapTracker::new(2, true);
    gw.register("a");
    gw.register("b");
    gw.register("a"); // refreshes "a"
    gw.register("c"); // evicts "b"
    assert!(gw.contains("a"));
    assert!(!gw.contains("b"));
    assert!(gw.contains("c"));
}
