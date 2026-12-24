use bitchat_protocol::{
    validate_restored_gossip_archive_with_watermark, CrewRadarState, CrewUwbDirection,
    CrewUwbSample, GatewaySessionState, GossipArchiveRestoreInput, GossipSyncEngine, GroupRegistry,
    GroupUpsertOutcome, HeldOwnGatewayUplink, NoiseRateLimitConfig, SyncConfig,
    CREW_UWB_SAMPLE_TTL_MS, GATEWAY_MAX_HELD_OWN_UPLINKS, IOS_MAX_GLOBAL_HANDSHAKES_PER_WINDOW,
    IOS_MAX_GLOBAL_MESSAGES_PER_WINDOW, PUBLIC_MESSAGE_MAX_BYTES,
};
use bitchat_wire::{
    BitchatGroup, BitchatPacket, FragmentPayload, GroupMember, MessageType, SyncTypeFlags,
    BROADCAST_RECIPIENT_ID,
};

#[test]
fn ios_rate_limit_defaults_match_spec() {
    let cfg = NoiseRateLimitConfig::ios_defaults();
    assert_eq!(
        cfg.max_global_handshakes,
        IOS_MAX_GLOBAL_HANDSHAKES_PER_WINDOW
    );
    assert_eq!(cfg.max_global_messages, IOS_MAX_GLOBAL_MESSAGES_PER_WINDOW);
}

#[test]
fn group_registry_restore_from_backup_preserves_founder_and_higher_epoch() {
    let founder_fp = "aa".repeat(32);
    let member_fp = "bb".repeat(32);
    let members = vec![
        GroupMember {
            fingerprint: founder_fp.clone(),
            signing_key: [0xAA; 32],
            nickname: "founder".to_string(),
            nostr_pubkey_hex: None,
        },
        GroupMember {
            fingerprint: member_fp.clone(),
            signing_key: [0xBB; 32],
            nickname: "bob".to_string(),
            nostr_pubkey_hex: None,
        },
    ];
    let gid = [0x11; 16];
    let base_group = BitchatGroup {
        group_id: gid,
        name: "Alpha".to_string(),
        epoch: 2,
        members,
        creator_fingerprint: founder_fp.clone(),
        admin_fingerprints: vec![founder_fp],
        crew_mode_enabled: false,
    };

    let mut reg = GroupRegistry::new();
    assert_eq!(
        reg.upsert(base_group.clone(), [0x55; 32], false, 2_000),
        GroupUpsertOutcome::Inserted
    );

    // Backup snapshot has epoch 3 for gid + a brand-new group 0x22.
    let mut backup_reg = GroupRegistry::new();
    let mut higher = base_group.clone();
    higher.epoch = 3;
    higher.name = "Alpha-v3".to_string();
    backup_reg.upsert(higher, [0x66; 32], false, 3_000);

    let mut second = base_group.clone();
    second.group_id = [0x22; 16];
    backup_reg.upsert(second, [0x77; 32], false, 3_000);

    let restored = reg.restore_from_backup_snapshot(backup_reg.export_snapshot());
    assert_eq!(restored, 2);
    assert_eq!(reg.record_by_group_id(&gid).unwrap().group.epoch, 3);
    assert_eq!(reg.record_by_group_id(&gid).unwrap().group.name, "Alpha-v3");
    assert!(reg.record_by_group_id(&[0x22; 16]).is_some());

    // Attempting to overwrite with a stale epoch (epoch 1) must be ignored.
    let mut stale_reg = GroupRegistry::new();
    let mut stale = base_group;
    stale.epoch = 1;
    stale_reg.upsert(stale, [0x88; 32], false, 1_000);
    assert_eq!(
        reg.restore_from_backup_snapshot(stale_reg.export_snapshot()),
        0
    );
    assert_eq!(reg.record_by_group_id(&gid).unwrap().group.epoch, 3);
}

#[test]
fn crew_radar_uwb_samples_expire_and_wipe() {
    let mut radar = CrewRadarState::new();
    let sample = CrewUwbSample {
        peer_id_short: "aabbccdd11223344".to_string(),
        distance_meters: 2.5,
        direction: Some(CrewUwbDirection { x: 0.0, z: -1.0 }),
        timestamp_ms: 10_000,
    };
    assert!(radar.record_uwb_sample("fp-a".to_string(), sample.clone(), 10_000));
    assert!(radar.active_uwb_sample("fp-a", 15_000).is_some());
    assert_eq!(
        radar.next_expiry_ms(),
        Some(10_000 + CREW_UWB_SAMPLE_TTL_MS)
    );
    assert!(radar
        .active_uwb_sample("fp-a", 10_000 + CREW_UWB_SAMPLE_TTL_MS)
        .is_none());
    assert!(radar.prune_expired(10_000 + CREW_UWB_SAMPLE_TTL_MS));
    assert!(radar.next_expiry_ms().is_none());

    assert!(radar.record_uwb_sample("fp-b".to_string(), sample, 10_000));
    radar.wipe();
    assert!(radar.active_uwb_sample("fp-b", 10_100).is_none());
}

#[test]
fn sync_engine_split_sync_surgical_fragment_eviction_and_watermark() {
    let cfg = SyncConfig {
        seen_capacity: 4,
        ..SyncConfig::default()
    };
    let mut engine = GossipSyncEngine::new([0x01; 8], cfg);

    let sender_a = [0xAA; 8];
    let sender_b = [0xBB; 8];
    let fid = [0x77; 8];
    let frag_payload = FragmentPayload {
        fragment_id: fid,
        index: 0,
        total: 2,
        original_type: MessageType::Message.as_u8(),
        data: vec![1, 2, 3, 4],
    }
    .encode()
    .unwrap();

    for sender in [sender_a, sender_b] {
        let pkt = BitchatPacket {
            version: 1,
            packet_type: MessageType::Fragment.as_u8(),
            sender_id: sender.to_vec(),
            recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
            timestamp: 10_000,
            payload: frag_payload.clone(),
            signature: Some(vec![0x11; 64]),
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };
        assert!(engine.on_public_packet_seen(pkt));
    }

    // Add 3 public messages so core + media = 5 > seen_capacity (4).
    for i in 0..3u8 {
        let pkt = BitchatPacket {
            version: 1,
            packet_type: MessageType::Message.as_u8(),
            sender_id: [i + 1; 8].to_vec(),
            recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
            timestamp: 10_000 + u64::from(i),
            payload: vec![b'x'; 16],
            signature: Some(vec![0x22; 64]),
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };
        assert!(engine.on_public_packet_seen(pkt));
    }

    assert!(engine.should_split_initial_sync(
        SyncTypeFlags::PUBLIC_MESSAGES,
        SyncTypeFlags::FRAGMENTS_AND_FILES,
        0,
        10_000,
    ));
    assert!(!engine.should_split_initial_sync(
        SyncTypeFlags::PUBLIC_MESSAGES,
        SyncTypeFlags::default(),
        0,
        10_000,
    ));

    // Surgical removal removes ONLY sender_a's fragment, leaving sender_b untouched!
    assert_eq!(engine.remove_fragments_for_key(sender_a, fid), 1);
    assert_eq!(engine.remove_fragments_for_key(sender_a, fid), 0);
    assert_eq!(engine.remove_fragments_for_key(sender_b, fid), 1);

    // Archive restore watermark filters messages at or before cleared_through_ms.
    let old_msg = BitchatPacket {
        version: 1,
        packet_type: MessageType::Message.as_u8(),
        sender_id: [0x10; 8].to_vec(),
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        timestamp: 5_000,
        payload: b"old".to_vec(),
        signature: Some(vec![0x11; 64]),
        ttl: 5,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    let new_msg = BitchatPacket {
        timestamp: 8_000,
        payload: b"new".to_vec(),
        ..old_msg.clone()
    };
    let plan = validate_restored_gossip_archive_with_watermark(
        &GossipArchiveRestoreInput {
            my_peer_id_hex: "0101010101010101".to_string(),
            local_signing_public_key: None,
            messages: vec![old_msg, new_msg],
            announcements: Vec::new(),
            blocked_fingerprints: Vec::new(),
            live_peers: vec![bitchat_protocol::GossipArchivePeerKeys {
                peer_id_hex: "1010101010101010".to_string(),
                signing_public_key: Some(vec![0x33; 32]),
                noise_public_key: Some(vec![0x44; 32]),
            }],
            historical_peers: Vec::new(),
            authenticated_signing_keys: Vec::new(),
            now_ms: 10_000,
        },
        Some(6_000),
        |_, _, _| true,
    );
    assert_eq!(plan.valid_messages.len(), 1);
    assert_eq!(plan.valid_messages[0].timestamp, 8_000);
    assert_eq!(PUBLIC_MESSAGE_MAX_BYTES, 8 * 1024 * 1024);
}

#[test]
fn gateway_held_own_uplinks_cap_and_drain() {
    let mut gw = GatewaySessionState::new();
    for i in 0..(GATEWAY_MAX_HELD_OWN_UPLINKS + 5) {
        assert!(gw.hold_own_uplink(HeldOwnGatewayUplink {
            event_id: format!("evt-{i}"),
            geohash: format!("geohash-{i}"),
            kind: 1,
            event_json: "{}".to_string(),
            mirror_to_default_relays: false,
        }));
    }
    assert_eq!(gw.held_own_uplink_count(), GATEWAY_MAX_HELD_OWN_UPLINKS);
    let drained = gw.drain_held_own_uplinks();
    assert_eq!(drained.len(), GATEWAY_MAX_HELD_OWN_UPLINKS);
    assert_eq!(drained[0].event_id, "evt-5");
    assert_eq!(gw.held_own_uplink_count(), 0);

    assert!(gw.hold_own_uplink(HeldOwnGatewayUplink {
        event_id: "x".to_string(),
        geohash: "9q8yy".to_string(),
        kind: 7,
        event_json: "{}".to_string(),
        mirror_to_default_relays: true,
    }));
    gw.wipe();
    assert_eq!(gw.held_own_uplink_count(), 0);
}
