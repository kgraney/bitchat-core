use bitchat_protocol::{
    extract_lightning_tokens, is_valid_action_name_token, normalize_lightning_uri,
    parse_action_emote, parse_extended_slash_command, parse_pay_command_args,
    resolve_local_wot_trust, ActionEmoteKind, ExtendedDeliveryStatus, ExtendedSlashCommand,
    LightningTokenKind, PayCommandMode, PrivateDeliveryAlias, PrivateDeliveryAttemptTracker,
    TransportKind, TrustLevel, VouchStore, ACTION_NAME_MAX_ACTOR_CHARS,
    ACTION_NAME_MAX_TARGET_CHARS,
};

#[test]
fn extended_slash_commands_and_pay_modes() {
    assert_eq!(
        parse_extended_slash_command("/ping @alice"),
        Some(ExtendedSlashCommand::Ping {
            target: Some("alice".into())
        })
    );
    assert_eq!(
        parse_extended_slash_command("/trace bob"),
        Some(ExtendedSlashCommand::Trace {
            target: Some("bob".into())
        })
    );
    assert_eq!(
        parse_extended_slash_command("/help"),
        Some(ExtendedSlashCommand::Help)
    );
    assert_eq!(
        parse_pay_command_args("500 coffee tip public"),
        PayCommandMode::PocketWallet {
            amount_sats: 500,
            memo: Some("coffee tip".into()),
            public_confirmed: true,
        }
    );
    assert_eq!(
        parse_pay_command_args("cashuAeyJ0b2tlbiI6W119"),
        PayCommandMode::CashuToken {
            raw_token: "cashuAeyJ0b2tlbiI6W119".into(),
            public_confirmed: false,
        }
    );
}

#[test]
fn lightning_token_extraction_normalization_and_precedence() {
    let inv = "lnbc10u1p0acdefg0234567890qrstuvwxyz";
    let lnurl = "LNURL1DP68GURN8GHJ7UM9WFMXJCM99E3K7MF0V9CXJ0M385EKVCENXC6R2C35XVUKXEFCV5MKVV34X5EKZD3EV56NYD3HXQURZEPEXEJXXEPNXSCRVWFNV9NXZCN9XQ6XYEFHVGCXXCMYXYMNSERXFQ5FNS";
    assert_eq!(
        normalize_lightning_uri(&format!("LIGHTNING:{inv}.")),
        Some(format!("lightning:{inv}"))
    );
    let text = format!(
        "pay ({inv}), or {lnurl}! also lightning:lntb20n1qqqqqqqqqqqqqqqqqqqq and lnbcrt10u1zzzzzzzzzzzzzzzzzzzz"
    );
    let toks = extract_lightning_tokens(&text);
    // Hard-capped at 3 tokens!
    assert_eq!(toks.len(), 3);
    assert_eq!(toks[0].kind, LightningTokenKind::Bolt11);
    assert_eq!(toks[0].raw, inv);
    assert_eq!(toks[1].kind, LightningTokenKind::Lnurl);
    assert_eq!(toks[2].kind, LightningTokenKind::LightningUri);

    // Higher-precedence https:// URL containing lnurl must NOT double-extract as bare LNURL.
    let in_url = format!("see https://example.com/{lnurl}");
    assert!(extract_lightning_tokens(&in_url).is_empty());
}

#[test]
fn action_emote_parser_templates_and_unicode_spoof_guards() {
    let hug = parse_action_emote("* Alice hugs @Bob *", false).unwrap();
    assert_eq!(hug.kind, ActionEmoteKind::Hug);
    assert_eq!(hug.actor, "Alice");
    assert_eq!(hug.target, "Bob");
    assert!(!hug.is_android_interop);

    let android_hug = parse_action_emote("* Alice sent Bob a warm hug *", false).unwrap();
    assert!(android_hug.is_android_interop);
    // Android public interop templates do NOT match in private chat mode.
    assert!(parse_action_emote("* Alice sent Bob a warm hug *", true).is_none());

    let slap =
        parse_action_emote("* Alice slaps Bob around a bit with a large trout *", true).unwrap();
    assert_eq!(slap.kind, ActionEmoteKind::Slap);

    // Anti-spoof checks: up to 2 interior letter-surrounded ZWNJs allowed, 3rd rejected,
    // edge ZWNJ rejected, Braille blank U+2800 / U+FFFC / U+FFFD / U+1D159 / URL rejected!
    assert!(is_valid_action_name_token(
        "a\u{200C}b\u{200C}c",
        ACTION_NAME_MAX_TARGET_CHARS
    ));
    assert!(!is_valid_action_name_token(
        "a\u{200C}b\u{200C}c\u{200C}d",
        ACTION_NAME_MAX_TARGET_CHARS
    ));
    assert!(!is_valid_action_name_token(
        "\u{200C}abc",
        ACTION_NAME_MAX_TARGET_CHARS
    ));
    assert!(!is_valid_action_name_token(
        "a\u{2800}b",
        ACTION_NAME_MAX_TARGET_CHARS
    ));
    assert!(!is_valid_action_name_token(
        "a\u{FFFC}b",
        ACTION_NAME_MAX_TARGET_CHARS
    ));
    assert!(!is_valid_action_name_token(
        "a\u{FFFD}b",
        ACTION_NAME_MAX_TARGET_CHARS
    ));
    assert!(!is_valid_action_name_token(
        "a\u{1D159}b",
        ACTION_NAME_MAX_TARGET_CHARS
    ));
    assert!(!is_valid_action_name_token(
        "https://evil.com",
        ACTION_NAME_MAX_ACTOR_CHARS
    ));
    assert!(!is_valid_action_name_token(
        "www.evil.com",
        ACTION_NAME_MAX_ACTOR_CHARS
    ));
}

#[test]
fn local_wot_trust_and_multi_alias_private_delivery_tracker() {
    let noise_key = [0x7Au8; 32];
    let fp = bitchat_wire::public_key_fingerprint_hex(&noise_key);
    let mut vouch = VouchStore::new();
    vouch.set_verified(&fp, true);

    let res = resolve_local_wot_trust(Some(&noise_key), None, &vouch, 1_000);
    assert_eq!(res.trust_level, TrustLevel::Verified);
    assert_eq!(res.resolved_fingerprint.as_deref(), Some(fp.as_str()));

    let res_route = resolve_local_wot_trust(None, Some(&noise_key), &vouch, 1_000);
    assert_eq!(res_route.trust_level, TrustLevel::Verified);

    let mut tracker = PrivateDeliveryAttemptTracker::new();
    tracker.begin_attempt(
        "conv-1".into(),
        "msg-1".into(),
        vec![
            PrivateDeliveryAlias {
                alias_id: "nostr-a".into(),
                transport: TransportKind::Nostr,
                is_connected: true,
                is_secure: true,
                last_activity_ms: 100,
            },
            PrivateDeliveryAlias {
                alias_id: "mesh-a".into(),
                transport: TransportKind::BleMesh,
                is_connected: true,
                is_secure: true,
                last_activity_ms: 50,
            },
        ],
    );
    assert_eq!(
        tracker.status("conv-1", "msg-1"),
        Some(ExtendedDeliveryStatus::NotSentYet)
    );
    // Mesh secure is tried BEFORE Nostr!
    let first = tracker.next_alias_to_try("conv-1", "msg-1").unwrap();
    assert_eq!(first.alias_id, "mesh-a");
    let st = tracker.record_alias_failure("conv-1", "msg-1", "mesh-a", "ble timeout");
    assert_eq!(st, ExtendedDeliveryStatus::Sending);
    let second = tracker.next_alias_to_try("conv-1", "msg-1").unwrap();
    assert_eq!(second.alias_id, "nostr-a");
    assert_eq!(
        tracker.record_delivered("conv-1", "msg-1", 1, 2),
        Some(ExtendedDeliveryStatus::PartiallyDelivered {
            reached: 1,
            total: 2
        })
    );
}
