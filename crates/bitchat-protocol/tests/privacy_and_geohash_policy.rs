use bitchat_protocol::{
    effective_privacy_policy, filter_passive_sampling_targets, filter_presence_targets,
    format_opaque_subscription_id, is_passive_sampling_allowed, is_presence_precision_allowed,
    panic_wipe_next_mode, plan_live_subscription_revocation, should_warn_share_precision,
    should_wipe_persisted_state_on_transition, GeohashChannelLevel, LiveLocationAccessPolicy,
    LiveSubscriptionRevocationPlan, PrivacyMode, PrivacyUserPreferences,
};

#[test]
fn geohash_passive_sampling_caps_live_cells_at_city_5_and_preserves_bookmarks() {
    let available: Vec<String> = vec![
        "u4".into(),       // Region (2)
        "u4pr".into(),     // Province (4)
        "U4PRU".into(),    // City (5)
        "u4pruy".into(),   // Neighborhood (6) - MUST NOT be passively sampled!
        "u4pruyd".into(),  // Block (7) - MUST NOT be passively sampled!
        "u4pruydq".into(), // Building (8) - MUST NOT be passively sampled!
    ];
    let bookmarks: Vec<String> = vec!["u4pruyd".into(), "9q8yyk".into()];

    // When live location enabled: passive live capped at <=5, explicit bookmarks preserved, active excluded.
    let targets = filter_passive_sampling_targets(&available, &bookmarks, Some("u4pru"), true);
    assert_eq!(targets, vec!["u4", "u4pr", "u4pruyd", "9q8yyk"]);

    // When live location disabled: ONLY explicit bookmarks are sampled.
    let bookmarks_only = filter_passive_sampling_targets(&available, &bookmarks, None, false);
    assert_eq!(bookmarks_only, vec!["u4pruyd", "9q8yyk"]);

    assert!(is_passive_sampling_allowed("u4pru"));
    assert!(!is_passive_sampling_allowed("u4pruy"));
    assert!(should_warn_share_precision("u4pruy"));
    assert!(!should_warn_share_precision("u4pru"));
    assert_eq!(
        GeohashChannelLevel::from_precision(5),
        Some(GeohashChannelLevel::City)
    );
    assert_eq!(GeohashChannelLevel::from_precision(3), None);
}

#[test]
fn presence_targets_require_foreground_live_location_and_precisions_2_4_5() {
    let available: Vec<String> = vec![
        "u".into(),
        "u4".into(),
        "u4p".into(),
        "u4pr".into(),
        "u4pru".into(),
        "u4pruy".into(),
    ];
    assert_eq!(
        filter_presence_targets(&available, true, true),
        vec!["u4", "u4pr", "u4pru"]
    );
    // Background or revoked live location suppresses presence heartbeats completely.
    assert!(filter_presence_targets(&available, true, false).is_empty());
    assert!(filter_presence_targets(&available, false, true).is_empty());
    assert!(is_presence_precision_allowed("u4"));
    assert!(is_presence_precision_allowed("u4pr"));
    assert!(is_presence_precision_allowed("u4pru"));
    assert!(!is_presence_precision_allowed("u4p"));
    assert!(!is_presence_precision_allowed("u4pruy"));

    let opaque = format_opaque_subscription_id("geo", &[0x0a, 0xbc, 0xde, 0xf0, 0x12, 0x34]);
    assert_eq!(opaque, "geo-0abcdef01234");
    assert!(!opaque.contains("u4pru"));
}

#[test]
fn live_location_consent_epoch_and_revocation_plan() {
    let mut gate = LiveLocationAccessPolicy::default();
    assert!(!gate.is_enabled());
    assert_eq!(gate.capture_token(), None);
    assert!(gate.accepts_token(None));

    let t1 = gate.set_enabled(true);
    assert!(t1.changed && !t1.revoked);
    let tok1 = gate.capture_token().unwrap();
    assert!(gate.accepts_token(Some(tok1)));

    // Revoking bumps epoch and rejects tok1; re-enabling gets tok2 != tok1 and still rejects tok1.
    let t2 = gate.set_enabled(false);
    assert!(t2.changed && t2.revoked);
    assert!(!gate.accepts_token(Some(tok1)));
    let _ = gate.set_enabled(true);
    let tok2 = gate.capture_token().unwrap();
    assert_ne!(tok1, tok2);
    assert!(!gate.accepts_token(Some(tok1)));
    assert!(gate.accepts_token(Some(tok2)));

    // Invalidate fences in-flight operations without toggling enabled.
    let gen = gate.invalidate();
    assert!(gate.is_enabled());
    assert_eq!(gate.capture_token(), Some(gen));
    assert!(!gate.accepts_token(Some(tok2)));

    let plan = plan_live_subscription_revocation(
        &[
            "wss://shared.example.com".into(),
            "wss://live-only.example.com".into(),
        ],
        &[
            "wss://shared.example.com".into(),
            "wss://dm-only.example.com".into(),
        ],
    );
    assert_eq!(
        plan,
        LiveSubscriptionRevocationPlan {
            close_on_shared_relays: vec!["wss://shared.example.com".into()],
            disconnect_live_only_relays: vec!["wss://live-only.example.com".into()],
        }
    );
}

#[test]
fn privacy_mode_matrix_matches_prv1_stealth_overrides() {
    let permissive = PrivacyUserPreferences {
        tor_enabled: false,
        persist_private_history: true,
        send_read_receipts: true,
        hide_app_switcher_screen: false,
        bridge_enabled: true,
        crew_location_sharing_enabled: true,
        wifi_aware_enabled: true,
        live_voice_auto_play_enabled: true,
    };

    let everyday = effective_privacy_policy(PrivacyMode::Everyday, permissive);
    assert!(!everyday.force_tor);
    assert!(!everyday.tor_enabled);
    assert!(everyday.persist_private_history);
    assert!(everyday.send_read_receipts);
    assert!(everyday.allow_dm_relay_list_publish);
    assert!(everyday.allow_nostr_route_exchange);
    assert!(everyday.allow_bridge);
    assert!(everyday.allow_clearnet_geocoding);
    assert!(everyday.allow_crew_location_sharing);
    assert!(everyday.allow_wifi_bulk_or_triband);
    assert!(!everyday.hide_notification_previews);
    assert!(!everyday.hide_app_switcher_screen);
    assert!(!everyday.disable_keyboard_learning);
    assert!(!everyday.triple_tap_panic_armed);

    let stealth = effective_privacy_policy(PrivacyMode::Stealth, permissive);
    assert!(stealth.force_tor);
    assert!(stealth.tor_enabled);
    assert!(!stealth.persist_private_history);
    assert!(!stealth.send_read_receipts);
    assert!(!stealth.allow_dm_relay_list_publish);
    assert!(!stealth.allow_nostr_route_exchange);
    assert!(!stealth.allow_bridge);
    assert!(!stealth.allow_clearnet_geocoding);
    assert!(!stealth.allow_crew_location_sharing);
    assert!(!stealth.allow_wifi_bulk_or_triband);
    assert!(stealth.hide_notification_previews);
    assert!(!stealth.allow_nearby_notifications);
    assert!(stealth.hide_app_switcher_screen);
    assert!(stealth.disable_keyboard_learning);
    assert!(!stealth.allow_live_voice_auto_play);
    assert!(!stealth.allow_remote_media_auto_fetch);
    assert!(stealth.triple_tap_panic_armed);

    assert!(should_wipe_persisted_state_on_transition(
        PrivacyMode::Everyday,
        PrivacyMode::Stealth
    ));
    assert!(!should_wipe_persisted_state_on_transition(
        PrivacyMode::Stealth,
        PrivacyMode::Everyday
    ));
    assert_eq!(
        panic_wipe_next_mode(PrivacyMode::Stealth),
        PrivacyMode::Stealth
    );
    assert_eq!(
        panic_wipe_next_mode(PrivacyMode::Everyday),
        PrivacyMode::Everyday
    );
}
