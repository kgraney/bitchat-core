use bitchat_protocol::{
    adaptive_relay_probability, is_gossip_syncable_type, is_timestamp_within_standard_skew,
    select_receipt_transport, transport_can_carry_content, DeliveryState, DropReason,
    FailureReason, GossipSyncEngine, MeshTopologyGraph, MessageRouter, PacketDeduplicator,
    PeerReachability, RelayDecision, RelayEngine, RequestSyncTracker, RouterCommand, RsrValidation,
    SyncConfig, TransportKind, DEFAULT_FAILOVER_DELAY_MS, DEFAULT_ROUTE_FAILURE_COOLDOWN_MS,
    DEFAULT_TOPOLOGY_ENTRY_TTL_MS, RSR_ACTIVITY_WINDOW_MS, RSR_BROADCAST_WINDOW_MS,
    RSR_MAX_RESPONSE_LIFETIME_MS, STANDARD_TIMESTAMP_SKEW_MS, SYNC_RESPONSE_MAX_PER_WINDOW,
};
use bitchat_wire::{
    BitchatPacket, MessageType, RequestSyncPacket, SyncTypeFlags, BROADCAST_RECIPIENT_ID,
};

const A: [u8; 8] = [0x0a; 8];
const B: [u8; 8] = [0x0b; 8];
const C: [u8; 8] = [0x0c; 8];
const D: [u8; 8] = [0x0d; 8];
const E: [u8; 8] = [0x0e; 8];
const F: [u8; 8] = [0x0f; 8];

#[test]
fn mesh_graph_confirmed_edges_v2_gating_origination_policy_and_expiry() {
    let mut g = MeshTopologyGraph::default();
    let t0 = 1_000_000u64;

    // One-way announce A -> B is unconfirmed and excluded from routing
    assert!(g.update_from_announcement(A, Some("alice"), Some(&[B, A]), true, t0, t0));
    assert!(!g.has_confirmed_edge(A, B, t0));
    let snap = g.snapshot(t0);
    assert_eq!(snap.edges.len(), 1);
    assert!(!snap.edges[0].is_confirmed);
    assert_eq!(snap.edges[0].confirmed_by, Some(A));

    // Stale/equal timestamp neighbor update ignored
    assert!(!g.update_from_announcement(A, Some("alice"), Some(&[C]), true, t0, t0 + 1));

    // B confirms A and links to C; C confirms B and links to D; D confirms C
    g.update_from_announcement(B, Some("bob"), Some(&[A, C]), true, t0, t0);
    g.update_from_announcement(C, Some("charlie"), Some(&[B, D]), false, t0, t0); // v1-only!
    g.update_from_announcement(D, Some("dave"), Some(&[C]), true, t0, t0);

    assert!(g.has_confirmed_edge(A, B, t0));
    assert!(g.has_confirmed_edge(B, C, t0));
    assert!(g.has_confirmed_edge(C, D, t0));

    // With require_v2_capable = true, path A -> B -> C -> D is blocked because C is v1-only!
    assert_eq!(g.find_source_route(A, D, 4, true, t0), None);
    // Without v2 gating, path is [B, C]
    assert_eq!(g.find_source_route(A, D, 4, false, t0), Some(vec![B, C]));

    // Once C is observed speaking v2, route succeeds!
    g.mark_v2_capable(C, t0);
    assert_eq!(g.find_source_route(A, D, 4, true, t0), Some(vec![B, C]));
    // Direct neighbor A -> B needs no intermediate hops -> None
    assert_eq!(g.find_source_route(A, B, 4, true, t0), None);

    // Check all 6 origination gates on a packet from A to D
    let base_pkt = BitchatPacket {
        version: 1,
        packet_type: MessageType::NoiseEncrypted.as_u8(),
        sender_id: A.to_vec(),
        recipient_id: Some(D.to_vec()),
        timestamp: t0,
        payload: vec![1, 2, 3],
        signature: None,
        ttl: 5,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    assert_eq!(
        g.plan_source_route_for_packet(&base_pkt, A, &[B], t0),
        Some(vec![B, C])
    );
    // Gate 1: not authored locally
    assert_eq!(g.plan_source_route_for_packet(&base_pkt, B, &[], t0), None);
    // Gate 2: broadcast recipient
    let mut bcast = base_pkt.clone();
    bcast.recipient_id = Some(BROADCAST_RECIPIENT_ID.to_vec());
    assert_eq!(g.plan_source_route_for_packet(&bcast, A, &[], t0), None);
    // Gate 3: TTL <= 1
    let mut low_ttl = base_pkt.clone();
    low_ttl.ttl = 1;
    assert_eq!(g.plan_source_route_for_packet(&low_ttl, A, &[], t0), None);
    // Gate 4: recipient directly connected
    assert_eq!(g.plan_source_route_for_packet(&base_pkt, A, &[D], t0), None);
    // Gate 6: recent route failure cooldown blocks origination until cooldown expires
    g.record_route_failure(A, D, t0 + 10);
    assert_eq!(
        g.plan_source_route_for_packet(&base_pkt, A, &[B], t0 + 100),
        None
    );
    assert_eq!(
        g.plan_source_route_for_packet(
            &base_pkt,
            A,
            &[B],
            t0 + 10 + DEFAULT_ROUTE_FAILURE_COOLDOWN_MS
        ),
        Some(vec![B, C])
    );

    // Exceeding max 4 intermediate hops (A-B-C-D-E-F -> 4 hops ok, 5 hops blocked)
    g.update_from_announcement(D, Some("dave"), Some(&[C, E]), true, t0 + 1, t0);
    g.update_from_announcement(E, Some("eve"), Some(&[D, F]), true, t0, t0);
    g.update_from_announcement(F, Some("frank"), Some(&[E]), true, t0, t0);
    assert_eq!(
        g.find_source_route(A, F, 4, true, t0),
        Some(vec![B, C, D, E])
    );
    assert_eq!(g.find_source_route(A, F, 3, true, t0), None);

    // Expiry removes stale topology claims
    let after_ttl = t0 + DEFAULT_TOPOLOGY_ENTRY_TTL_MS + 1;
    assert!(!g.has_confirmed_edge(A, B, after_ttl));
    g.prune_expired(after_ttl);
    assert!(g.snapshot(after_ttl).edges.is_empty());
}

#[test]
fn relay_engine_handles_drops_loops_voice_ttl_cap_source_routes_and_dedup() {
    let mut relay = RelayEngine::new(B);
    let t0 = 500_000u64;

    let mk_pkt =
        |sender: [u8; 8], recipient: Option<[u8; 8]>, ptype: u8, ttl: u8, ts: u64| BitchatPacket {
            version: 1,
            packet_type: ptype,
            sender_id: sender.to_vec(),
            recipient_id: recipient.map(|r| r.to_vec()),
            timestamp: ts,
            payload: vec![1, 2, 3, 4],
            signature: None,
            ttl,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };

    // Addressed to self -> drop
    assert_eq!(
        relay.evaluate_relay(&mk_pkt(A, Some(B), 0x11, 5, t0), 5, t0, 0.0),
        RelayDecision::Drop(DropReason::AddressedToSelf)
    );
    // Own packet -> drop
    assert_eq!(
        relay.evaluate_relay(&mk_pkt(B, None, 0x02, 5, t0), 5, t0, 0.0),
        RelayDecision::Drop(DropReason::OwnPacket)
    );
    // Link-local RequestSync & AnnounceV2 -> drop
    assert_eq!(
        relay.evaluate_relay(
            &mk_pkt(A, None, MessageType::RequestSync.as_u8(), 1, t0),
            5,
            t0,
            0.0
        ),
        RelayDecision::Drop(DropReason::LinkLocalType)
    );
    assert_eq!(
        relay.evaluate_relay(
            &mk_pkt(A, None, MessageType::AnnounceV2.as_u8(), 1, t0),
            5,
            t0,
            0.0
        ),
        RelayDecision::Drop(DropReason::LinkLocalType)
    );
    // Unknown type -> drop
    assert_eq!(
        relay.evaluate_relay(&mk_pkt(A, None, 0xFE, 5, t0), 5, t0, 0.0),
        RelayDecision::Drop(DropReason::UnknownType)
    );
    // TTL 0 -> drop
    assert_eq!(
        relay.evaluate_relay(&mk_pkt(A, None, 0x02, 0, t0), 5, t0, 0.0),
        RelayDecision::Drop(DropReason::TtlExpired)
    );

    // Normal broadcast floods once with TTL-1, second identical packet dropped as DuplicatePacket
    let msg = mk_pkt(A, None, 0x02, 5, t0);
    match relay.evaluate_relay(&msg, 5, t0, 0.0) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 4),
        other => panic!("expected Flood, got {other:?}"),
    }
    assert_eq!(
        relay.evaluate_relay(&msg, 5, t0 + 10, 0.0),
        RelayDecision::Drop(DropReason::DuplicatePacket)
    );

    // VoiceFrame TTL capped to 5 when network_size > 6
    let voice = mk_pkt(A, None, MessageType::VoiceFrame.as_u8(), 9, t0 + 1);
    match relay.evaluate_relay(&voice, 10, t0, 0.0) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 5),
        other => panic!("expected Flood with capped TTL 5, got {other:?}"),
    }

    // Source-routed v2 packet forwards unicast to next hop; last hop forwards to recipient
    let routed = BitchatPacket {
        version: 2,
        packet_type: MessageType::NoiseEncrypted.as_u8(),
        sender_id: A.to_vec(),
        recipient_id: Some(D.to_vec()),
        timestamp: t0 + 2,
        payload: vec![9, 9],
        signature: None,
        ttl: 5,
        route: Some(vec![B.to_vec(), C.to_vec()]),
        is_rsr: false,
        wire_payload: None,
    };
    assert_eq!(
        relay.evaluate_relay(&routed, 5, t0, 0.0),
        RelayDecision::ForwardUnicast {
            next_hop: C,
            packet: BitchatPacket {
                ttl: 4,
                ..routed.clone()
            },
            fallback_flood: true,
        }
    );

    // Duplicate hop in route -> RouteLoopDetected
    let looped = BitchatPacket {
        timestamp: t0 + 3,
        route: Some(vec![B.to_vec(), C.to_vec(), B.to_vec()]),
        ..routed.clone()
    };
    assert_eq!(
        relay.evaluate_relay(&looped, 5, t0, 0.0),
        RelayDecision::Drop(DropReason::RouteLoopDetected)
    );

    // Adaptive probability throttle in large network (TTL=2, net=120 -> prob 0.40)
    assert!((adaptive_relay_probability(2, 120) - 0.40).abs() < 1e-9);
    let low_ttl_msg = mk_pkt(A, None, 0x02, 3, t0 + 4);
    assert_eq!(
        relay.evaluate_relay(&low_ttl_msg, 120, t0, 0.90),
        RelayDecision::Drop(DropReason::ProbabilisticThrottle)
    );

    // Timestamp skew check (±2 minutes)
    assert!(is_timestamp_within_standard_skew(
        t0 - STANDARD_TIMESTAMP_SKEW_MS,
        t0
    ));
    assert!(is_timestamp_within_standard_skew(
        t0 + STANDARD_TIMESTAMP_SKEW_MS,
        t0
    ));
    assert!(!is_timestamp_within_standard_skew(
        t0 - STANDARD_TIMESTAMP_SKEW_MS - 1,
        t0
    ));
    assert!(!is_timestamp_within_standard_skew(
        t0 + STANDARD_TIMESTAMP_SKEW_MS + 1,
        t0
    ));

    // Deduplicator capacity & TTL expiry
    let mut dedup = PacketDeduplicator::new(2, 1_000);
    assert!(dedup.check_and_insert([1; 16], 100));
    assert!(!dedup.check_and_insert([1; 16], 200));
    assert!(dedup.check_and_insert([2; 16], 200));
    assert!(dedup.check_and_insert([3; 16], 300)); // evicts [1; 16]
    assert_eq!(dedup.len(), 2);
    assert!(dedup.check_and_insert([1; 16], 301));
    assert!(dedup.check_and_insert([2; 16], 1_500)); // expired past 1000ms
}

#[test]
fn rsr_tracker_allowlist_windows_and_sync_rate_limit() {
    let mut tracker = RequestSyncTracker::new();
    let t0 = 1_000_000u64;

    let msg_pkt = BitchatPacket {
        version: 1,
        packet_type: MessageType::Message.as_u8(),
        sender_id: B.to_vec(),
        recipient_id: None,
        timestamp: t0 - 600_000, // 10 min old historical packet (allowed for valid RSR!)
        payload: b"old msg".to_vec(),
        signature: None,
        ttl: 0,
        route: None,
        is_rsr: true,
        wire_payload: None,
    };

    // Unsolicited RSR is rejected
    assert_eq!(
        tracker.validate_rsr(B, &msg_pkt, None, t0),
        RsrValidation::Unsolicited
    );

    // Register unicast request to B -> accepted, slides activity window up to 300s max
    tracker.register_unicast_request(B, t0);
    assert_eq!(
        tracker.validate_rsr(B, &msg_pkt, None, t0 + 20_000),
        RsrValidation::Accepted
    );
    // Activity slid to t0 + 20s, so t0 + 45s is still within 30s of last activity!
    assert_eq!(
        tracker.validate_rsr(B, &msg_pkt, None, t0 + 45_000),
        RsrValidation::Accepted
    );
    // Past max 300s hard lifetime -> rejected even if active
    assert_eq!(
        tracker.validate_rsr(B, &msg_pkt, None, t0 + RSR_MAX_RESPONSE_LIFETIME_MS + 1),
        RsrValidation::Unsolicited
    );

    // Non-syncable types (Leave, NoiseEncrypted, VoiceFrame, nested Fragment, directed Message) -> DisallowedType
    tracker.register_broadcast_request(t0 + 400_000);
    let t1 = t0 + 401_000;
    for bad_type in [
        MessageType::Leave.as_u8(),
        MessageType::NoiseHandshake.as_u8(),
        MessageType::NoiseEncrypted.as_u8(),
        MessageType::VoiceFrame.as_u8(),
        MessageType::CourierEnvelope.as_u8(),
    ] {
        assert!(!is_gossip_syncable_type(bad_type));
        let p = BitchatPacket {
            packet_type: bad_type,
            timestamp: t1,
            ..msg_pkt.clone()
        };
        assert_eq!(
            tracker.validate_rsr(C, &p, None, t1),
            RsrValidation::DisallowedType
        );
    }
    // Nested fragment (Fragment wrapping Fragment) rejected
    let frag_pkt = BitchatPacket {
        packet_type: MessageType::Fragment.as_u8(),
        timestamp: t1,
        ..msg_pkt.clone()
    };
    assert_eq!(
        tracker.validate_rsr(C, &frag_pkt, Some(MessageType::Fragment.as_u8()), t1),
        RsrValidation::DisallowedType
    );
    assert_eq!(
        tracker.validate_rsr(C, &frag_pkt, Some(MessageType::FileTransfer.as_u8()), t1),
        RsrValidation::Accepted
    );

    // Future-dated RSR (> +2 min) rejected
    let future_pkt = BitchatPacket {
        timestamp: t1 + STANDARD_TIMESTAMP_SKEW_MS + 1,
        ..msg_pkt.clone()
    };
    assert_eq!(
        tracker.validate_rsr(C, &future_pkt, None, t1),
        RsrValidation::FutureDated
    );

    // Broadcast window expires strictly after 30s
    assert_eq!(
        tracker.validate_rsr(
            C,
            &msg_pkt,
            None,
            t0 + 400_000 + RSR_BROADCAST_WINDOW_MS + 1
        ),
        RsrValidation::Unsolicited
    );

    // Sync engine per-peer response rate limit (8 per 30s)
    let mut engine = GossipSyncEngine::new(A, SyncConfig::default());
    engine.on_public_packet_seen(BitchatPacket {
        timestamp: t1,
        is_rsr: false,
        ..msg_pkt.clone()
    });
    let empty_req = RequestSyncPacket {
        p: 10,
        m: 1,
        data: vec![],
        types: Some(SyncTypeFlags::MESSAGE),
        since_timestamp: None,
        fragment_id_filter: None,
    };
    for i in 0..SYNC_RESPONSE_MAX_PER_WINDOW {
        let out = engine.handle_sync_request(B, &empty_req, t1 + (i as u64) * 100);
        assert_eq!(out.len(), 1);
        assert!(out[0].is_rsr);
        assert_eq!(out[0].ttl, 0);
    }
    // 9th request within 30s is rate-limited
    assert!(engine
        .handle_sync_request(B, &empty_req, t1 + 5_000)
        .is_empty());
    // After 30s window passes, responses resume
    assert_eq!(
        engine
            .handle_sync_request(B, &empty_req, t1 + RSR_ACTIVITY_WINDOW_MS + 1_000)
            .len(),
        1
    );
}

#[test]
fn message_router_failover_receipts_courier_and_ttl_expiry() {
    let mut router = MessageRouter::default();
    let t0 = 2_000_000u64;

    // Content limits: 300B fits Nostr (0x02) but NOT BLE/Courier (255B 0x01)
    let long_content = "x".repeat(300);
    assert!(!transport_can_carry_content(
        TransportKind::BleMesh,
        &long_content
    ));
    assert!(transport_can_carry_content(
        TransportKind::Nostr,
        &long_content
    ));

    // Peer reachable over BLE (connected, secure) and Nostr (prompt, secure)
    let reach = vec![
        PeerReachability {
            transport: TransportKind::BleMesh,
            connected: true,
            reachable: true,
            prompt: true,
            secure: true,
        },
        PeerReachability {
            transport: TransportKind::Nostr,
            connected: false,
            reachable: true,
            prompt: true,
            secure: true,
        },
    ];
    router.update_peer_reachability("bob", reach.clone(), t0);
    assert_eq!(
        select_receipt_transport(&reach, true),
        Some(TransportKind::BleMesh)
    );

    // 1. Send short DM -> picks connected BLE first
    let cmds = router.send_private("bob", "m1", "hi bob", t0).unwrap();
    assert_eq!(
        cmds,
        vec![RouterCommand::SendViaTransport {
            peer_key: "bob".into(),
            message_id: "m1".into(),
            content: "hi bob".into(),
            transport: TransportKind::BleMesh,
        }]
    );

    // 2. BLE doesn't ack within 4s -> tick() fails over to Nostr!
    let failover = router.tick(t0 + DEFAULT_FAILOVER_DELAY_MS);
    assert_eq!(
        failover,
        vec![RouterCommand::SendViaTransport {
            peer_key: "bob".into(),
            message_id: "m1".into(),
            content: "hi bob".into(),
            transport: TransportKind::Nostr,
        }]
    );

    // 3. Nostr relay accepts it -> status advances to Sent, and transient disconnect does NOT courier-deposit!
    let sent_cmds = router.on_transport_sent("bob", "m1", TransportKind::Nostr, Some("npub1bob"));
    assert_eq!(
        sent_cmds,
        vec![RouterCommand::UpdateStatus {
            peer_key: "bob".into(),
            message_id: "m1".into(),
            state: DeliveryState::Sent,
        }]
    );
    assert!(router
        .update_peer_reachability("bob", vec![], t0 + 5_000)
        .is_empty());

    // 4. Delivery receipt retires outbox entry and sets Delivered
    let ack_cmds = router.on_receipt("bob", "m1", false);
    assert_eq!(
        ack_cmds,
        vec![RouterCommand::UpdateStatus {
            peer_key: "bob".into(),
            message_id: "m1".into(),
            state: DeliveryState::Delivered,
        }]
    );
    assert_eq!(router.pending_count(), 0);

    // 5. Offline peer with bridge courier enabled deposits to bridge courier, then expires past TTL
    router.set_bridge_courier_enabled(true);
    let off_cmds = router
        .send_private("bob", "m2", "offline msg", t0 + 10_000)
        .unwrap();
    assert_eq!(
        off_cmds,
        vec![RouterCommand::DepositToCourier {
            peer_key: "bob".into(),
            message_id: "m2".into(),
            content: "offline msg".into(),
            via_bridge: true,
        }]
    );
    let dropped = router.tick(t0 + 10_000 + bitchat_protocol::DEFAULT_MESSAGE_TTL_MS + 1);
    assert_eq!(
        dropped,
        vec![RouterCommand::DropMessage {
            peer_key: "bob".into(),
            message_id: "m2".into(),
            reason: FailureReason::TtlExpired,
        }]
    );
    assert_eq!(router.pending_count(), 0);
}
