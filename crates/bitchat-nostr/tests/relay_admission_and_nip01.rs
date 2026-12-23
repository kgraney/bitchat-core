use std::collections::BTreeMap;

use bitchat_nostr::{
    closed_should_keep_subscription, encode_client_close, encode_client_event, encode_client_req,
    generate_keypair, parse_relay_message, NostrEvent, NostrFilter, RelayEventAdmission,
    RelayInboundAdmissionGate, RelayInboundMessage, RelayQuarantineConfig, RelayQuarantineTracker,
    RelayStrikeOutcome, DEFAULT_MAX_INBOUND_RELAY_MESSAGE_BYTES,
};

fn sign_test_event(
    content: &str,
    kind: u32,
    tags: Vec<Vec<String>>,
    created_at: i64,
) -> NostrEvent {
    let kp = generate_keypair().unwrap();
    let priv_bytes = hex::decode(&kp.private_key_hex).unwrap();
    NostrEvent::new(kp.public_key_hex.clone(), created_at, kind, tags, content)
        .sign(&priv_bytes)
        .unwrap()
}

#[test]
fn nip01_wire_codec_and_filter_matching() {
    let ev = sign_test_event(
        "hello",
        20000,
        vec![
            vec!["G".to_string(), "U4PRU".to_string()],
            vec!["p".to_string(), "AbCd".to_string()],
        ],
        1_700_000_000,
    );

    // Client encodings
    let req_json = encode_client_req(
        "sub-1",
        &[NostrFilter {
            kinds: Some(vec![20000, 20001]),
            since: Some(1_699_999_000),
            limit: Some(200),
            tag_filters: BTreeMap::from([("g".to_string(), vec!["u4pru".to_string()])]),
            ..Default::default()
        }],
    )
    .unwrap();
    assert!(req_json.starts_with(r#"["REQ","sub-1",{"#));
    assert!(req_json.contains(r##""#g":["u4pru"]"##));
    assert_eq!(
        encode_client_close("sub-1").unwrap(),
        r#"["CLOSE","sub-1"]"#
    );
    let ev_req = encode_client_event(&ev).unwrap();
    assert!(ev_req.starts_with(r#"["EVENT",{"#));

    // Filter matching: #g is case-insensitive on name & value; #p is case-sensitive.
    let g_filter = NostrFilter {
        kinds: Some(vec![20000]),
        since: Some(1_700_000_000),
        until: Some(1_700_000_000),
        tag_filters: BTreeMap::from([("g".to_string(), vec!["u4pru".to_string()])]),
        ..Default::default()
    };
    assert!(g_filter.matches(&ev));

    let p_mismatch = NostrFilter {
        tag_filters: BTreeMap::from([("p".to_string(), vec!["abcd".to_string()])]),
        ..Default::default()
    };
    assert!(!p_mismatch.matches(&ev));

    let p_match = NostrFilter {
        tag_filters: BTreeMap::from([("p".to_string(), vec!["AbCd".to_string()])]),
        ..Default::default()
    };
    assert!(p_match.matches(&ev));

    // Relay response parsing: EVENT, EOSE, OK, CLOSED, AUTH, NOTICE, Unknown
    let event_frame = format!(r#"["EVENT","sub-1",{}]"#, ev.to_json().unwrap());
    assert_eq!(
        parse_relay_message(&event_frame, DEFAULT_MAX_INBOUND_RELAY_MESSAGE_BYTES).unwrap(),
        RelayInboundMessage::Event {
            subscription_id: "sub-1".to_string(),
            event: ev
        }
    );
    assert_eq!(
        parse_relay_message(r#"["EOSE","sub-1"]"#, 1024).unwrap(),
        RelayInboundMessage::Eose {
            subscription_id: "sub-1".to_string()
        }
    );
    assert_eq!(
        parse_relay_message(r#"["OK","abc",true,""]"#, 1024).unwrap(),
        RelayInboundMessage::Ok {
            event_id: "abc".to_string(),
            accepted: true,
            message: String::new()
        }
    );
    assert_eq!(
        parse_relay_message(r#"["CLOSED","sub-1","auth-required: login"]"#, 1024).unwrap(),
        RelayInboundMessage::Closed {
            subscription_id: "sub-1".to_string(),
            message: "auth-required: login".to_string()
        }
    );
    // CLOSED missing message string degrades to Unknown (matches Android NostrResponseTest).
    assert_eq!(
        parse_relay_message(r#"["CLOSED","sub-1"]"#, 1024).unwrap(),
        RelayInboundMessage::Unknown {
            message_type: "CLOSED".to_string()
        }
    );
    assert!(closed_should_keep_subscription(
        "Auth-Required: please auth"
    ));
    assert!(closed_should_keep_subscription("restricted: members only"));
    assert!(!closed_should_keep_subscription("rate-limited: slow down"));

    assert_eq!(
        parse_relay_message(r#"["AUTH","challenge-123"]"#, 1024).unwrap(),
        RelayInboundMessage::Auth {
            challenge: "challenge-123".to_string()
        }
    );
    assert_eq!(
        parse_relay_message(r#"["NOTICE","hello"]"#, 1024).unwrap(),
        RelayInboundMessage::Notice {
            message: "hello".to_string()
        }
    );

    // Reject oversized frame and missing required EVENT fields.
    assert!(parse_relay_message(&event_frame, 10).is_err());
    assert!(parse_relay_message(r#"["EVENT","sub-1",{"id":"a"}]"#, 1024).is_err());
}

#[test]
fn forged_event_never_poisons_dedup_cache_and_quarantines_relay() {
    let relay = "wss://relay.example.com";
    let genuine = sign_test_event(
        "genuine",
        20000,
        vec![vec!["g".into(), "u4pru".into()]],
        100,
    );
    let mut forged = genuine.clone();
    forged.sig = Some("0".repeat(128));

    let mut gate = RelayInboundAdmissionGate::new(100, RelayQuarantineConfig::default());
    let filter = NostrFilter {
        kinds: Some(vec![20000]),
        tag_filters: BTreeMap::from([("g".to_string(), vec!["u4pru".to_string()])]),
        ..Default::default()
    };

    // Scope mismatch rejected before Schnorr & before dedup.
    assert_eq!(
        gate.admit_event(
            "wss://other.example.com",
            &forged,
            Some(&filter),
            Some(&[relay.to_string()]),
            false,
            1_000,
        ),
        RelayEventAdmission::RejectScopeMismatch
    );
    assert!(!gate.dedup_contains(&genuine.id));

    // Forged copy arrives first: MUST be rejected AND MUST NOT poison dedup cache!
    assert_eq!(
        gate.admit_event(relay, &forged, Some(&filter), None, false, 1_000),
        RelayEventAdmission::InvalidSignature {
            strike_count: 1,
            quarantined: false,
            cooldown_ms: 0,
            cooldown_until_ms: 0,
        }
    );
    assert!(!gate.dedup_contains(&genuine.id));

    // Genuine event with the exact same `id` arrives next: ADMITTED!
    assert_eq!(
        gate.admit_event(relay, &genuine, Some(&filter), None, false, 1_500),
        RelayEventAdmission::Admit
    );
    assert!(gate.dedup_contains(&genuine.id));

    // Replay of genuine event is now deduplicated.
    assert_eq!(
        gate.admit_event(relay, &genuine, Some(&filter), None, false, 1_600),
        RelayEventAdmission::Duplicate
    );

    // observe_only verifies signature but does NOT pollute dedup cache.
    let genuine2 = sign_test_event("obs", 20000, vec![vec!["g".into(), "u4pru".into()]], 101);
    assert_eq!(
        gate.admit_event(relay, &genuine2, Some(&filter), None, true, 1_700),
        RelayEventAdmission::Admit
    );
    assert!(!gate.dedup_contains(&genuine2.id));

    // 7 more forged strikes (distinct unseen IDs) within 60s trigger quarantine #1 (60s cooldown).
    let mut forged_fresh =
        sign_test_event("bad", 20000, vec![vec!["g".into(), "u4pru".into()]], 102);
    forged_fresh.sig = Some("0".repeat(128));
    for i in 0..6 {
        let out = gate.admit_event(
            relay,
            &forged_fresh,
            Some(&filter),
            None,
            false,
            2_000 + i * 100,
        );
        assert_eq!(
            out,
            RelayEventAdmission::InvalidSignature {
                strike_count: 2 + i as usize,
                quarantined: false,
                cooldown_ms: 0,
                cooldown_until_ms: 0,
            }
        );
    }
    let q = gate.admit_event(relay, &forged_fresh, Some(&filter), None, false, 3_000);
    assert_eq!(
        q,
        RelayEventAdmission::InvalidSignature {
            strike_count: 8,
            quarantined: true,
            cooldown_ms: 60_000,
            cooldown_until_ms: 63_000,
        }
    );
    assert!(gate.is_quarantined(relay, 3_000));
    assert_eq!(gate.remaining_cooldown_ms(relay, 33_000), 30_000);
    assert!(!gate.is_quarantined(relay, 63_000));
}

#[test]
fn quarantine_ladder_escalates_and_resets_after_healthy_uptime() {
    let mut tracker = RelayQuarantineTracker::new(RelayQuarantineConfig {
        strike_threshold: 2,
        strike_window_ms: 60_000,
        cooldown_ladder_ms: vec![60_000, 120_000, 300_000],
        healthy_reset_ms: 300_000,
    });
    let r = "wss://bad.example.com";

    // Ban #1 -> 60s
    assert_eq!(
        tracker.record_invalid_signature_strike(r, 1_000),
        RelayStrikeOutcome::Recorded {
            strike_count: 1,
            threshold: 2
        }
    );
    assert_eq!(
        tracker.record_invalid_signature_strike(r, 2_000),
        RelayStrikeOutcome::Quarantined {
            cooldown_ms: 60_000,
            cooldown_until_ms: 62_000,
            escalation_count: 1
        }
    );

    // Ban #2 -> 120s
    tracker.record_invalid_signature_strike(r, 70_000);
    assert_eq!(
        tracker.record_invalid_signature_strike(r, 71_000),
        RelayStrikeOutcome::Quarantined {
            cooldown_ms: 120_000,
            cooldown_until_ms: 191_000,
            escalation_count: 2
        }
    );

    // Clock rollback hardening clamps remaining cooldown to max_cooldown (300s).
    assert_eq!(tracker.remaining_cooldown_ms(r, 10_000), 181_000);

    // Ban #3 -> 300s cap; Ban #4 stays capped at 300s.
    tracker.record_invalid_signature_strike(r, 200_000);
    assert_eq!(
        tracker.record_invalid_signature_strike(r, 201_000),
        RelayStrikeOutcome::Quarantined {
            cooldown_ms: 300_000,
            cooldown_until_ms: 501_000,
            escalation_count: 3
        }
    );

    // After 5 minutes of healthy connected uptime, escalation resets back to ban #1 (60s).
    tracker.on_connected(r, 505_000);
    tracker.on_verified_activity(r, 810_000);
    tracker.record_invalid_signature_strike(r, 811_000);
    assert_eq!(
        tracker.record_invalid_signature_strike(r, 812_000),
        RelayStrikeOutcome::Quarantined {
            cooldown_ms: 60_000,
            cooldown_until_ms: 872_000,
            escalation_count: 1
        }
    );
}
