//! Regression tests for Step 5 correctness & security audit fixes in `bitchat-protocol`
//! (sync engine, peer registry, bridge, BLE policies, spam filter, history policy, interactions,
//! nicknames/commands, rich text, and clock-rollback hardening).

use std::collections::HashMap;

use bitchat_crypto::{ed25519_derive_public_key, ed25519_sign};
use bitchat_protocol::{
    aggregate_reactions, classify_channel_attention, count_links, find_geohash_pubkey_for_block,
    find_standalone_geohashes, is_own_message, is_reaction_removal, merge_history_snapshots,
    migrate_legacy_location_threads, resolve_member_selector, split_nickname_suffix,
    tokenize_rich_text, validate_restored_gossip_archive_with_watermark, BleConnectCandidate,
    BleConnectionScheduler, BlePrivateMediaReceiptStore, BleSourceRouteFailureCache,
    BoundedRateTracker, BridgeSessionState, CarrierRelayConfig, CarrierRelayState,
    ChannelAttention, DisappearingTimer, GossipArchiveAuthenticatedKey, GossipArchivePeerKeys,
    GossipArchiveRestoreInput, GossipSyncEngine, HistoryMessageRecord, HistorySnapshot,
    InteractionMessageKind, MemberCandidate, MemberSelectionResult, MeshPeerRegistry,
    NamedPeerEntry, NicknameResolution, QueuedUplinkItem, RichTextTokenKind, ScopedReadReceipt,
    SpamFilter, SpamVerdict, SyncConfig, ThreadTombstone, TimelineMessageRef,
    FILE_TRANSFER_MAX_BYTES,
};
use bitchat_wire::{
    encode_reaction, BitchatPacket, MessageType, NostrCarrierDirection, RemoteMediaDescriptor,
    RequestSyncPacket, SyncTypeFlags, BROADCAST_RECIPIENT_ID,
};

fn pkt(ty: MessageType, sender: [u8; 8], ts: u64, payload: Vec<u8>) -> BitchatPacket {
    BitchatPacket {
        version: 1,
        packet_type: ty.as_u8(),
        sender_id: sender.to_vec(),
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        timestamp: ts,
        payload,
        signature: Some(vec![7; 64]),
        ttl: 5,
        route: None,
        is_rsr: false,
        wire_payload: None,
    }
}

#[test]
fn h21_h22_m23_sync_engine_eclipse_auth_supremacy_announce_ordering_and_oversized_packet() {
    let t0 = 1_800_000_000_000u64;

    // H-21: 200 fresh sybil Announces must NOT set since_timestamp to an Announce timestamp
    // or eclipse real non-announce messages!
    let mut a = GossipSyncEngine::new([1; 8], SyncConfig::default());
    let mut b = GossipSyncEngine::new([2; 8], SyncConfig::default());
    for i in 0..10u64 {
        let m = pkt(
            MessageType::Message,
            [5; 8],
            t0 - 300_000 - i * 1_000,
            format!("real-{i}").into_bytes(),
        );
        b.on_public_packet_seen_at(m.clone(), t0, 0, Some(500));
        if i != 7 {
            a.on_public_packet_seen_at(m, t0, 0, Some(500));
        }
    }
    for i in 0..200u64 {
        let s = (i + 1_000).to_be_bytes();
        let ann = pkt(MessageType::Announce, s, t0 + 100_000, vec![1, 2, 3]);
        a.on_public_packet_seen_at(ann, t0, 0, Some(500));
    }
    let req_pkt = a
        .build_sync_request(Some([2; 8]), Some(SyncTypeFlags::PUBLIC_MESSAGES), None, t0)
        .unwrap();
    let req = RequestSyncPacket::decode(&req_pkt.payload).unwrap();
    assert_eq!(req.since_timestamp, None);
    let plan = b.plan_sync_response([1; 8], &req, t0, false, 0);
    assert!(plan.packets.iter().any(|p| p.payload == b"real-7"));

    // M-23: older Announce must NOT overwrite newer latest_announcements; oversized FileTransfer
    // exceeding FILE_TRANSFER_MAX_BYTES must NOT wipe existing file transfers.
    let mut s = GossipSyncEngine::new([9; 8], SyncConfig::default());
    let newer_ann = pkt(MessageType::Announce, [3; 8], t0, b"new".to_vec());
    let older_ann = pkt(MessageType::Announce, [3; 8], t0 - 5_000, b"old".to_vec());
    assert!(
        s.on_public_packet_seen_at(newer_ann, t0, 0, Some(500))
            .accepted
    );
    assert!(
        !s.on_public_packet_seen_at(older_ann, t0, 0, Some(500))
            .accepted
    );

    let small_ft = pkt(MessageType::FileTransfer, [3; 8], t0, vec![0xAA; 128]);
    let huge_ft = pkt(
        MessageType::FileTransfer,
        [3; 8],
        t0 + 1,
        vec![0xBB; FILE_TRANSFER_MAX_BYTES + 1],
    );
    assert!(
        s.on_public_packet_seen_at(small_ft, t0, 0, Some(500))
            .accepted
    );
    assert!(
        !s.on_public_packet_seen_at(huge_ft, t0, 0, Some(500))
            .accepted
    );
    // Small file transfer must still be present!
    let empty_req = RequestSyncPacket {
        p: 8,
        m: 1,
        data: vec![],
        types: Some(SyncTypeFlags::FILE_TRANSFER),
        since_timestamp: None,
        fragment_id_filter: None,
    };
    let resp = s.plan_sync_response([4; 8], &empty_req, t0 + 2, false, 0);
    assert_eq!(resp.packets.len(), 1);
    assert_eq!(resp.packets[0].payload.len(), 128);

    // H-22: validate_restored_gossip_archive_with_watermark Pass 2 prefers auth_by_noise over
    // a poisoned TOFU signing_public_key in live_peers!
    let auth_priv = [0x11u8; 32];
    let auth_pub = ed25519_derive_public_key(&auth_priv).unwrap();
    let tofu_priv = [0x22u8; 32];
    let tofu_pub = ed25519_derive_public_key(&tofu_priv).unwrap();
    let peer_noise = [0x42u8; 32];
    let peer_id = [0x42u8; 8];
    let peer_hex = hex::encode(peer_id);

    let sign_msg = |sk: &[u8; 32], text: &[u8]| {
        let mut p = pkt(MessageType::Message, peer_id, t0, text.to_vec());
        p.signature = None;
        let preimage = p.signing_preimages_for_verification().unwrap()[0].clone();
        p.signature = Some(ed25519_sign(sk, &preimage).unwrap().to_vec());
        p
    };
    let auth_msg = sign_msg(&auth_priv, b"authentic");
    let forged_msg = sign_msg(&tofu_priv, b"forged-by-tofu");

    let input = GossipArchiveRestoreInput {
        my_peer_id_hex: "0000000000000001".into(),
        local_signing_public_key: None,
        now_ms: t0 + 1_000,
        announcements: vec![],
        messages: vec![auth_msg.clone(), forged_msg],
        live_peers: vec![GossipArchivePeerKeys {
            peer_id_hex: peer_hex,
            noise_public_key: Some(peer_noise.to_vec()),
            signing_public_key: Some(tofu_pub.to_vec()), // poisoned TOFU key!
        }],
        historical_peers: vec![],
        authenticated_signing_keys: vec![GossipArchiveAuthenticatedKey {
            noise_public_key: peer_noise.to_vec(),
            signing_public_key: auth_pub.to_vec(),
        }],
        blocked_fingerprints: vec![],
    };
    let out = validate_restored_gossip_archive_with_watermark(&input, None, |sig, msg, pk| {
        bitchat_crypto::ed25519_verify(pk, msg, sig)
    });
    assert_eq!(out.valid_messages.len(), 1);
    assert_eq!(out.valid_messages[0].payload, b"authentic");
}

#[test]
fn h23_m23_peer_registry_protects_verified_peers_and_capabilities() {
    let mut reg = MeshPeerRegistry::new(180_000);
    let peer_a = "0102030405060708";
    let peer_b = "1112131415161718";
    let nk = vec![0x11; 32];
    let sk = vec![0x22; 32];

    reg.update_peer_info(
        peer_a,
        "Alice".into(),
        nk.clone(),
        sk.clone(),
        true,
        Some(0x00FF),
        true,
        None,
        None,
        1_000,
        1_000,
    );
    // Unverified legacy peer with same nickname after 15s must NOT evict verified Alice!
    let res = reg.add_or_update_legacy_peer(peer_b, "Alice".into(), 20_000, 20_000);
    assert!(res.evicted_stale_peer_ids.is_empty());
    assert!(reg.get_peer(peer_a).is_some());

    // Legacy update targeting Alice's peer_id must NOT overwrite her verified nickname!
    reg.add_or_update_legacy_peer(peer_a, "Spoofed".into(), 21_000, 21_000);
    assert_eq!(reg.get_peer(peer_a).unwrap().nickname, "Alice");

    // M-23: update_peer_info with capabilities_raw: None must NOT wipe existing capabilities!
    reg.update_peer_info(
        peer_a,
        "Alice".into(),
        nk,
        sk,
        true,
        None,
        true,
        None,
        None,
        22_000,
        22_000,
    );
    assert_eq!(reg.get_peer(peer_a).unwrap().capabilities_raw, Some(0x00FF));
}

#[test]
fn h24_m5_m22_m23_bridge_downlink_clock_zero_cap_rate_and_blocked_order() {
    let t = 1_800_000_000_000u64;
    let day = 86_400_000u64;

    // M-5: max_queued_uplinks == 0 must not infinite-loop!
    let mut cfg = CarrierRelayConfig::bridge_default();
    cfg.max_queued_uplinks = 0;
    let mut relay = CarrierRelayState::new(cfg);
    assert!(relay.enqueue_uplink(QueuedUplinkItem {
        event_id: "e1".into(),
        depositor: "p1".into(),
        scope: "u4pru".into(),
        created_at_secs: (t / 1_000) as i64,
        event_json: "{}".into(),
    }));

    // H-24: record_downlink_emitted trims future stamps before pushing so clock setback never
    // pins a future stamp at index 0.
    let mut relay2 = CarrierRelayState::new(CarrierRelayConfig::bridge_default());
    relay2.record_downlink_emitted("future".into(), t + day);
    relay2.record_downlink_emitted("now".into(), t);
    // After 61s past t, BOTH stamps are trimmed cleanly and next downlink is not frozen!
    for i in 0..30u64 {
        relay2.record_downlink_emitted(format!("b{i}"), t + 61_000 + i * 3_500);
    }
    assert!(
        relay2.enqueue_downlink(bitchat_protocol::PendingDownlinkItem {
            scope: "u4pru".into(),
            event_id: "fresh".into(),
            created_at_secs: ((t + 200_000) / 1_000) as i64,
            event_json: "{}".into(),
            allow_published_event: false,
            live_location_token: None,
            radio_message_id_hint: None,
        })
    );
    assert!(relay2.pop_next_downlink(t + 200_000).is_some());

    // M-22: BoundedRateTracker::has_capacity agrees with allow() after clock setback.
    let mut rt = BoundedRateTracker::new(1, 60_000, 10);
    assert!(rt.allow("k", t + day));
    assert!(!rt.has_capacity("k", t));
    assert!(!rt.allow("k", t));

    // M-23: blocked senders in BridgeSessionState must NOT consume global inbound rate limit!
    let mut bridge = BridgeSessionState::new();
    bridge.set_enabled(true);
    let now_s = (t / 1_000) as i64;
    let honest_pk = "2".repeat(64);
    for i in 0..605u64 {
        let ev_id = format!("{:064x}", i + 1);
        let blocked_pk = format!("{:064x}", i + 10_000);
        let _ = bridge.admit_mesh_carrier(
            NostrCarrierDirection::FromBridge,
            "u4pruy",
            &ev_id,
            &blocked_pk,
            20_000,
            now_s,
            "spam",
            &[vec!["r".into(), "u4pruy".into()]],
            "{}",
            "peer1",
            false,
            false,
            true, // sender_is_blocked!
            t,
            || true,
        );
    }
    let legit_ev = format!("{:064x}", 9_999u64);
    let legit = bridge.admit_mesh_carrier(
        NostrCarrierDirection::FromBridge,
        "u4pruy",
        &legit_ev,
        &honest_pk,
        20_000,
        now_s,
        "hello world",
        &[vec!["r".into(), "u4pruy".into()]],
        "{}",
        "peer1",
        false,
        false,
        false,
        t,
        || true,
    );
    assert!(matches!(
        legit,
        bitchat_protocol::BridgeCarrierOutcome::DeliverDownlink {
            should_inject_message: true,
            ..
        }
    ));
}

#[test]
fn h25_m23_ble_policies_clock_rollback_and_media_unlink_merge() {
    let t = 1_800_000_000_000u64;
    let day = 86_400_000u64;

    // H-25: BleConnectionScheduler must not lock out connections after clock steps backward!
    let mut sched = BleConnectionScheduler::new();
    sched.observe_candidate(BleConnectCandidate {
        peripheral_id: "p1".into(),
        rssi: -50,
        connectable: true,
        last_seen_ms: t + day,
    });
    assert!(sched.pick_next_to_connect(0, 0, 0, t + day).is_some());
    sched.record_failure("p2", true, t + day);
    sched.observe_candidate(BleConnectCandidate {
        peripheral_id: "p2".into(),
        rssi: -50,
        connectable: true,
        last_seen_ms: t,
    });
    assert!(sched.pick_next_to_connect(0, 0, 0, t).is_some());

    // H-25: BleSourceRouteFailureCache must not suppress for 24h after clock steps backward!
    let mut cache = BleSourceRouteFailureCache::new();
    cache.mark_suppressed("peer-x", t + day);
    assert!(!cache.is_suppressed("peer-x", t));

    // M-23: BlePrivateMediaReceiptStore::mark_deleted merges pending_unlink_paths instead of dropping!
    let mut receipts = BlePrivateMediaReceiptStore::new();
    assert!(receipts.mark_deleted("m1".into(), vec!["images/incoming/a.jpg".into()], 1_000));
    assert!(receipts.mark_deleted("m1".into(), vec!["images/incoming/b.jpg".into()], 2_000));
    let pending = receipts.pending_unlink_items();
    assert_eq!(pending.len(), 2);
}

#[test]
fn h26_m22_m24_spam_filter_pollution_distinct_senders_vtab_and_clock_rollback() {
    // M-24: vertical tab `\u{000B}` separates URLs so attackers can't pack links as 1!
    assert_eq!(
        count_links("https://a.example\u{000B}https://b.example\u{000B}https://c.example"),
        3
    );

    // H-26: rejected spam must NOT pollute global recent_texts, and repeats_other_senders must
    // count distinct senders (one sender sending 2 allowed copies must not censor an honest user!).
    let mut filter = SpamFilter::default();
    let now = 1_000_000_000i64;
    let phrase = "this is a normal message that honest users might type";
    // Attacker sends 4 copies: 2 Allowed (allowed_repeats=1), 2 RepeatedMessage (rejected).
    assert_eq!(
        filter.check("mallory", "a1", phrase, now, now, true),
        SpamVerdict::Allowed
    );
    assert_eq!(
        filter.check("mallory", "a2", phrase, now + 100, now + 100, true),
        SpamVerdict::Allowed
    );
    assert_eq!(
        filter.check("mallory", "a3", phrase, now + 200, now + 200, true),
        SpamVerdict::RepeatedMessage
    );
    assert_eq!(
        filter.check("mallory", "a4", phrase, now + 300, now + 300, true),
        SpamVerdict::RepeatedMessage
    );
    // Honest user Alice posting the phrase once sees only 1 distinct prior sender (mallory <= 1),
    // NOT 2 or 4 copies -> Allowed!
    assert_eq!(
        filter.check("alice", "u1", phrase, now + 400, now + 400, true),
        SpamVerdict::Allowed
    );

    // M-22: backward clock jump must not permanently freeze token bucket refills!
    let mut cf = SpamFilter::default();
    let day = 86_400_000i64;
    let burst_msgs = [
        "alpha bravo charlie delta echo foxtrot",
        "golf hotel india juliet kilo lima",
        "mike november oscar papa quebec romeo",
        "sierra tango uniform victor whiskey xray",
        "yankee zulu mercury venus earth mars",
        "jupiter saturn uranus neptune pluto moon",
    ];
    for (i, text) in burst_msgs.iter().enumerate() {
        assert_eq!(
            cf.check("bob", &format!("f{i}"), text, now + day, now + day, true),
            SpamVerdict::Allowed
        );
    }
    // Clock steps back by 1 day; after 15s past `now`, bucket refills cleanly!
    assert_eq!(
        cf.check(
            "bob",
            "after1",
            "cobalt nickel copper zinc gallium",
            now,
            now,
            true
        ),
        SpamVerdict::MessageRate
    );
    assert_eq!(
        cf.check(
            "bob",
            "after2",
            "silver cadmium indium tin antimony",
            now + 15_000,
            now + 15_000,
            true
        ),
        SpamVerdict::Allowed
    );
}

#[test]
fn h27_m23_history_merge_live_timers_tombstone_orphans_and_legacy_migration() {
    let media_marker = RemoteMediaDescriptor {
        url: "https://blossom.example.com/a".into(),
        key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        cipher_sha256: "a".repeat(64),
        plain_sha256: "b".repeat(64),
        mime_type: "image/jpeg".into(),
        file_name: "pic.jpg".into(),
        size_bytes: 100,
    }
    .encode()
    .unwrap();
    let live_msg = HistoryMessageRecord {
        id: "m1".into(),
        sender_peer_id: "peer1".into(),
        content: media_marker,
        timestamp_secs: 1_000,
        delivery_rank: 1,
    };

    // H-27a: disk == None must STILL honor live_timers (ephemeral chat must NOT leak!).
    let mut live = HistorySnapshot::default();
    live.messages_by_peer_id
        .insert("peer1".into(), vec![live_msg.clone()]);
    let live_timers = HashMap::from([("peer1".into(), DisappearingTimer::Ephemeral)]);
    let merged = merge_history_snapshots(None, &live, &live_timers, 1_100);
    assert!(!merged.snapshot.messages_by_peer_id.contains_key("peer1"));

    // H-27b: tombstoned message in merge_history_snapshots must report orphaned_remote_media!
    let mut disk = HistorySnapshot::default();
    disk.messages_by_peer_id
        .insert("peer1".into(), vec![live_msg]);
    let mut live_del = HistorySnapshot::default();
    live_del.deleted_message_ids.push("m1".into());
    let merged2 = merge_history_snapshots(Some(&disk), &live_del, &HashMap::new(), 1_100);
    assert!(!merged2.snapshot.messages_by_peer_id.contains_key("peer1"));
    assert_eq!(merged2.orphaned_remote_media.len(), 1);

    // M-23: migrate_legacy_location_threads rekeys deleted_thread_messages, scoped read receipts,
    // and first_unread_message_id_by_peer_id!
    let pk = "a".repeat(64);
    let legacy = format!("nostr_{}", &pk[..16]);
    let mut snap = HistorySnapshot::default();
    snap.nostr_key_mapping.insert(legacy.clone(), pk.clone());
    snap.geo_dm_geohash_by_peer_id
        .insert(legacy.clone(), "u4pru".into());
    snap.first_unread_message_id_by_peer_id
        .insert(legacy.clone(), "msg-1".into());
    snap.deleted_thread_messages.push(ThreadTombstone {
        thread_id: legacy.clone(),
        message_id: "del-1".into(),
    });
    snap.scoped_read_receipts.push(ScopedReadReceipt {
        thread_id: legacy.clone(),
        message_id: "rr-1".into(),
    });
    snap.scoped_withheld_read_receipts.push(ScopedReadReceipt {
        thread_id: legacy.clone(),
        message_id: "wh-1".into(),
    });
    let migrated = migrate_legacy_location_threads(&snap, |_, gh| format!("nostr_geo_{gh}"));
    assert_eq!(
        migrated
            .first_unread_message_id_by_peer_id
            .get("nostr_geo_u4pru")
            .map(String::as_str),
        Some("msg-1")
    );
    assert_eq!(
        migrated.deleted_thread_messages[0].thread_id,
        "nostr_geo_u4pru"
    );
    assert_eq!(
        migrated.scoped_read_receipts[0].thread_id,
        "nostr_geo_u4pru"
    );
    assert_eq!(
        migrated.scoped_withheld_read_receipts[0].thread_id,
        "nostr_geo_u4pru"
    );
}

#[test]
fn h28_h29_h30_m24_interactions_nicknames_and_rich_text() {
    let mk_msg = |id: &str, sender: &str, content: &str, peer: Option<&str>| TimelineMessageRef {
        id: id.into(),
        wire_message_id: None,
        sender: sender.into(),
        content: content.into(),
        sender_peer_id: peer.map(str::to_owned),
        sender_nostr_pubkey: None,
        is_private: true,
        is_bridged: false,
        bridge_radio_message_id_hint: None,
        kind: InteractionMessageKind::Text,
        timestamp_ms: 1_000,
    };

    // H-28: in multi-party groups, a peer sharing our nickname with a different sender_peer_id
    // must NOT hijack Reactor::Me even if my_nickname is supplied, while 1:1 private messages
    // still allow nickname fallback across rotated peer IDs (and public chats never do).
    let impostor = mk_msg(
        "r1",
        "alice",
        &encode_reaction("👍", "msg-12345678"),
        Some("other-peer"),
    );
    let mut public_impostor = impostor.clone();
    public_impostor.is_private = false;
    assert!(!is_own_message(&public_impostor, "my-peer", Some("alice")));
    assert!(is_own_message(&impostor, "my-peer", Some("alice")));
    assert!(!is_own_message(&impostor, "my-peer", None));
    let base = mk_msg("msg-12345678", "bob", "hi", Some("bob-peer"));
    let my_react = mk_msg(
        "r0",
        "alice",
        &encode_reaction("👍", "msg-12345678"),
        Some("my-peer"),
    );
    let summary = aggregate_reactions(
        &[base.clone(), my_react.clone(), impostor],
        "my-peer",
        Some("alice"),
        true,
    );
    assert_eq!(summary.by_message[0].reactions[0].count, 2);
    assert!(summary.by_message[0].reactions[0].is_mine);

    // M-24: stands_after matches by 8-char prefix just like aggregate_reactions!
    let short_r = mk_msg(
        "r2",
        "alice",
        &encode_reaction("🔥", "msg-1234"),
        Some("my-peer"),
    );
    let long_r = mk_msg(
        "r3",
        "alice",
        &encode_reaction("🔥", "msg-12345678"),
        Some("my-peer"),
    );
    assert!(is_reaction_removal(
        &long_r,
        &[base, short_r, long_r.clone()],
        "my-peer",
        Some("alice"),
        false,
    ));

    // H-29: member whose nickname ends in `#dead` is selectable by `@troll#dead`!
    let members = vec![MemberCandidate {
        id: "m-troll".into(),
        nickname: "troll#dead".into(),
        fingerprint_hex: "1122334455667788".into(),
    }];
    assert_eq!(
        resolve_member_selector("@troll#dead", &members),
        MemberSelectionResult::Unique("m-troll".into())
    );

    // M-24: split_nickname_suffix keeps `#1234` intact instead of empty base;
    // find_geohash_pubkey_for_block reports Ambiguous when nickname matches another peer's suffix.
    assert_eq!(split_nickname_suffix("#1234"), ("#1234", ""));
    assert_eq!(split_nickname_suffix("alice#1234"), ("alice", "#1234"));

    let participants = vec![
        NamedPeerEntry {
            id: "0000000000000000000000000000000000000000000000000000000000009999".into(),
            nickname: "abcd".into(),
        },
        NamedPeerEntry {
            id: "000000000000000000000000000000000000000000000000000000000000abcd".into(),
            nickname: "victim".into(),
        },
    ];
    assert_eq!(
        find_geohash_pubkey_for_block("abcd", &participants),
        NicknameResolution::Ambiguous
    );

    // H-30 & M-24: NFD combining marks in mentions, `C#` reply identity, `/@handle` URLs, and
    // Unicode boundaries on geohashes!
    assert_eq!(
        classify_channel_attention("hey @Cafe\u{0301}!", "Café", None),
        ChannelAttention::Mention
    );
    assert_eq!(
        classify_channel_attention("hey @Cafe\u{0301}!", "Cafe", None),
        ChannelAttention::None
    );
    assert_eq!(
        classify_channel_attention("> @C#: hello\nsure", "C#", None),
        ChannelAttention::Reply
    );

    let url_text = "watch https://youtube.com/@alice/#9q8yy now";
    let tokens = tokenize_rich_text(url_text);
    assert_eq!(tokens.len(), 1);
    assert!(matches!(tokens[0].kind, RichTextTokenKind::Url { .. }));
    assert!(find_standalone_geohashes(url_text).is_empty());

    assert!(find_standalone_geohashes("café#9q8yy and #9q8yyé").is_empty());
    assert_eq!(find_standalone_geohashes("meet at #9q8yy!").len(), 1);

    // L-11b: restore_archive_snapshot enforces PUBLIC_MESSAGE_MAX_BYTES.
    let mut engine = GossipSyncEngine::new([0x01; 8], SyncConfig::default());
    let oversized_msg = pkt(
        MessageType::Message,
        [0x77; 8],
        1_000,
        vec![0x42; bitchat_protocol::PUBLIC_MESSAGE_MAX_BYTES + 1],
    );
    let restored = engine.restore_archive_snapshot(vec![oversized_msg], vec![], 100, 1_000);
    assert_eq!(restored.added_count, 0);
    assert!(restored.retained_messages.is_empty());
    assert!(engine.messages_is_empty());
}
