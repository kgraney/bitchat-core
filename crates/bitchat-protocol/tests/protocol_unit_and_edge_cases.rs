use bitchat_protocol::{
    adaptive_relay_probability, is_gossip_syncable_type, is_timestamp_within_standard_skew,
    select_receipt_transport, transport_can_carry_content, DeliveryState, DropReason,
    FailureReason, GossipSyncEngine, MeshTopologyGraph, MessageRouter, PacketDeduplicator,
    PeerReachability, RelayDecision, RelayEngine, RequestSyncTracker, RouterCommand, RsrValidation,
    SyncConfig, TransportKind, BOARD_POST_CAPACITY, DEFAULT_FAILOVER_DELAY_MS,
    DEFAULT_MESSAGE_TTL_MS, DEFAULT_ROUTE_FAILURE_COOLDOWN_MS, DEFAULT_TOPOLOGY_ENTRY_TTL_MS,
    PREKEY_BUNDLE_CAPACITY, PREKEY_BUNDLE_MAX_AGE_MS, PUBLIC_MESSAGE_MAX_AGE_MS,
    RSR_ACTIVITY_WINDOW_MS, RSR_BROADCAST_WINDOW_MS, RSR_MAX_RESPONSE_LIFETIME_MS,
    STANDARD_TIMESTAMP_SKEW_MS, SYNC_RESPONSE_MAX_PER_WINDOW,
};
use bitchat_wire::{
    BitchatPacket, FragmentPayload, MessageType, PrekeyBundle, PrekeyEntry, RequestSyncPacket,
    SyncTypeFlags, BROADCAST_RECIPIENT_ID,
};

const A: [u8; 8] = [0x0a; 8];
const B: [u8; 8] = [0x0b; 8];
const C: [u8; 8] = [0x0c; 8];
const D: [u8; 8] = [0x0d; 8];
const E: [u8; 8] = [0x0e; 8];
const F: [u8; 8] = [0x0f; 8];

fn gossip_packet(
    sender: [u8; 8],
    packet_type: MessageType,
    ts: u64,
    payload: Vec<u8>,
) -> BitchatPacket {
    BitchatPacket {
        version: 1,
        packet_type: packet_type.as_u8(),
        sender_id: sender.to_vec(),
        recipient_id: None,
        timestamp: ts,
        payload,
        signature: None,
        ttl: 5,
        route: None,
        is_rsr: false,
        wire_payload: None,
    }
}

/// Prekey bundle owned by the static key `[owner; 32]`, broadcast by `sender`.
fn prekey_packet(sender: [u8; 8], owner: u8, ts: u64) -> BitchatPacket {
    let bundle = PrekeyBundle {
        noise_static_public_key: [owner; 32],
        prekeys: vec![PrekeyEntry {
            id: 1,
            public_key: [2; 32],
        }],
        generated_at: ts,
        signature: [3; 64],
    };
    let payload = bundle.encode().unwrap();
    gossip_packet(sender, MessageType::PrekeyBundle, ts, payload)
}

fn request_all(types: SyncTypeFlags) -> RequestSyncPacket {
    RequestSyncPacket {
        p: 8,
        m: 1,
        data: vec![],
        types: Some(types),
        since_timestamp: None,
        fragment_id_filter: None,
    }
}

#[test]
fn prekey_bundles_keep_one_newest_entry_per_owner_and_expire() {
    let t0 = 1_700_000_000_000u64;
    let req = request_all(SyncTypeFlags::PREKEY_BUNDLE);
    let serve = |e: &mut GossipSyncEngine, now: u64| {
        let planned = e.plan_sync_response(D, &req, now, false, now).packets;
        assert_eq!(planned, e.handle_sync_request(D, &req, now));
        planned
    };
    let mut e = GossipSyncEngine::new(A, SyncConfig::default());
    let see = |e: &mut GossipSyncEngine, p| e.on_public_packet_seen_at(p, t0, t0, None).accepted;

    // One bundle re-broadcast under many sender IDs occupies one slot.
    for i in 0..=255u8 {
        assert_eq!(see(&mut e, prekey_packet([i; 8], 1, t0)), i == 0);
    }
    assert_eq!(serve(&mut e, t0).len(), 1);
    // Newer replaces, older is refused, and garbage is never stored.
    assert!(see(&mut e, prekey_packet(B, 1, t0 + 5)));
    assert!(!see(&mut e, prekey_packet(C, 1, t0 + 4)));
    assert!(!see(
        &mut e,
        gossip_packet(B, MessageType::PrekeyBundle, t0, vec![1, 2])
    ));
    assert_eq!(serve(&mut e, t0 + 1)[0].timestamp, t0 + 5);

    // A flood of owners stops at capacity without evicting the known one, which can still refresh.
    for owner in 2..=255u8 {
        see(&mut e, prekey_packet(C, owner, t0));
    }
    assert_eq!(serve(&mut e, t0 + 2).len(), PREKEY_BUNDLE_CAPACITY);
    assert!(see(&mut e, prekey_packet(B, 1, t0 + 6)));

    // Neither board posts nor bundles can evict the other.
    for i in 0..500u64 {
        e.on_public_packet_seen_at(
            gossip_packet(C, MessageType::BoardPost, t0 + i, vec![7]),
            t0 + i,
            t0 + i,
            None,
        );
    }
    assert_eq!(serve(&mut e, t0 + 3).len(), PREKEY_BUNDLE_CAPACITY);
    let board = request_all(SyncTypeFlags::BOARD_POST);
    assert_eq!(
        e.plan_sync_response(D, &board, t0 + 3, false, t0)
            .packets
            .len(),
        BOARD_POST_CAPACITY
    );

    // Both request builders advertise stored bundles and posts.
    for (types, count) in [
        (SyncTypeFlags::PREKEY_BUNDLE, PREKEY_BUNDLE_CAPACITY),
        (SyncTypeFlags::BOARD_POST, BOARD_POST_CAPACITY),
    ] {
        let snap = e
            .build_gcs_request_payload(types, 128, 400, 0.01, t0 + 500)
            .unwrap();
        assert_eq!((snap.included_count, snap.since_timestamp), (count, None));
        let pkt = e
            .build_sync_request(Some(D), Some(types), None, t0 + 500)
            .unwrap();
        for payload in [snap.encoded_payload, pkt.payload] {
            let req = RequestSyncPacket::decode(&payload).unwrap();
            assert!(e
                .plan_sync_response(D, &req, t0 + 500, false, t0)
                .packets
                .is_empty());
        }
    }

    // Bundles expire after 24 hours, whether or not a sweep ran first.
    let expired = t0 + 6 + PREKEY_BUNDLE_MAX_AGE_MS + 1;
    assert!(e.handle_sync_request(D, &req, expired).is_empty());
    assert!(e.prune_expired(expired, expired, None).other_pruned);
    assert!(e
        .plan_sync_response(D, &req, expired, false, expired)
        .packets
        .is_empty());
    assert!(
        !e.on_public_packet_seen_at(prekey_packet(B, 1, t0), expired, expired, None)
            .accepted
    );
}

#[test]
fn sync_responses_skip_expired_packets_and_the_requesters_own() {
    let t0 = 1_700_000_000_000u64;
    let types = SyncTypeFlags::ANNOUNCE.union(SyncTypeFlags::MESSAGE);
    let req = request_all(types);
    let mut e = GossipSyncEngine::new(A, SyncConfig::default());
    for sender in [B, C] {
        for ty in [MessageType::Announce, MessageType::Message] {
            assert!(e.on_public_packet_seen(gossip_packet(sender, ty, t0, vec![1])));
        }
    }
    let senders = |pkts: Vec<BitchatPacket>| -> Vec<Vec<u8>> {
        pkts.into_iter().map(|p| p.sender_id).collect()
    };
    assert_eq!(
        senders(e.handle_sync_request(B, &req, t0)),
        vec![C.to_vec(); 2]
    );
    assert_eq!(
        senders(e.plan_sync_response(B, &req, t0, false, t0).packets),
        vec![C.to_vec(); 2]
    );
    let limit = t0 + PUBLIC_MESSAGE_MAX_AGE_MS;
    assert_eq!(e.handle_sync_request(D, &req, limit).len(), 2);
    assert!(e.handle_sync_request(D, &req, limit + 1).is_empty());
}

#[test]
fn synchronized_peers_do_not_resend_a_large_equal_timestamp_fragment_stream() {
    let t0 = 1_700_000_000_000u64;
    let types = SyncTypeFlags::FRAGMENT;
    let mut e = GossipSyncEngine::new(A, SyncConfig::default());
    for index in 0..500u16 {
        let payload = FragmentPayload {
            fragment_id: [9; 8],
            index,
            total: 500,
            original_type: MessageType::FileTransfer.as_u8(),
            data: vec![1],
        }
        .encode()
        .unwrap();
        let pkt = gossip_packet(C, MessageType::Fragment, t0, payload);
        assert!(e.on_public_packet_seen_at(pkt, t0, t0, None).accepted);
    }
    let snap = e
        .build_gcs_request_payload(types, 128, 400, 0.01, t0)
        .unwrap();
    assert_eq!(snap.included_count, 500);
    let pkt = e
        .build_sync_request(Some(D), Some(types), None, t0)
        .unwrap();
    for payload in [snap.encoded_payload, pkt.payload] {
        let req = RequestSyncPacket::decode(&payload).unwrap();
        assert!(req.data.len() <= RequestSyncPacket::DEFAULT_MAX_ACCEPT_BYTES);
        assert!(e
            .plan_sync_response(D, &req, t0, false, t0)
            .packets
            .is_empty());
    }
}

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
    // Gate 0: already-routed packet and raw Fragment never originate a new source route
    let mut already_routed = base_pkt.clone();
    already_routed.route = Some(vec![B.to_vec()]);
    assert_eq!(
        g.plan_source_route_for_packet(&already_routed, A, &[B], t0),
        None
    );
    let mut frag_pkt = base_pkt.clone();
    frag_pkt.packet_type = MessageType::Fragment.as_u8();
    assert_eq!(g.plan_source_route_for_packet(&frag_pkt, A, &[B], t0), None);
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
    g.record_route_failure(A, D, t0 + 101 - DEFAULT_ROUTE_FAILURE_COOLDOWN_MS);
    assert_eq!(
        g.plan_source_route_for_packet(&base_pkt, A, &[B], t0 + 100),
        None
    );
    assert_eq!(
        g.plan_source_route_for_packet(&base_pkt, A, &[B], t0 + 101),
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

    // Expiry removes stale topology claims AND stale nicknames
    let after_ttl = t0 + DEFAULT_TOPOLOGY_ENTRY_TTL_MS + 1;
    assert!(!g.has_confirmed_edge(A, B, after_ttl));
    assert!(g.snapshot(after_ttl).nodes.is_empty());
    g.prune_expired(after_ttl);
    assert!(g.snapshot(after_ttl).edges.is_empty());
    assert!(g.snapshot(after_ttl).nodes.is_empty());

    // neighbors == None preserves existing edges (does not wipe); Some(&[]) explicitly clears
    assert!(g.update_from_announcement(A, Some("alice"), Some(&[B]), true, t0 + 10, after_ttl));
    assert!(g.update_from_announcement(B, Some("bob"), Some(&[A]), true, t0 + 10, after_ttl));
    assert!(g.has_confirmed_edge(A, B, after_ttl));
    // Omitted neighbors TLV (None) updates nickname without wiping A -> B
    assert!(g.update_from_announcement(A, Some("alice-v2"), None, true, t0 + 20, after_ttl));
    assert!(g.has_confirmed_edge(A, B, after_ttl));
    // Explicit empty neighbors list (Some(&[])) clears A -> B
    assert!(g.update_from_announcement(A, None, Some(&[]), true, t0 + 30, after_ttl));
    assert!(!g.has_confirmed_edge(A, B, after_ttl));

    // Local updates accept same-millisecond changes and protect local root under capacity pressure
    let mut bounded = MeshTopologyGraph::with_capacity(60_000, 30_000, 2);
    assert!(bounded.update_from_announcement(B, None, Some(&[C]), true, 1, t0));
    assert!(bounded.update_from_announcement(C, None, Some(&[B]), true, 1, t0));
    // Table is full (2 remote peers); local update MUST still succeed by evicting oldest non-neighbor
    assert!(bounded.update_local_neighbors(A, &[B], t0));
    assert!(bounded.update_local_neighbors(A, &[B, C], t0)); // same-ms update accepted!
    assert!(
        bounded.has_confirmed_edge(A, B, t0)
            || bounded.snapshot(t0).nodes.iter().any(|n| n.peer_id == A)
    );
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
    // TTL 0 and TTL 1 -> drop (TTL 1 is final hop; never emit TTL 0 relay frames)
    assert_eq!(
        relay.evaluate_relay(&mk_pkt(A, None, 0x02, 0, t0), 5, t0, 0.0),
        RelayDecision::Drop(DropReason::TtlExpired)
    );
    assert_eq!(
        relay.evaluate_relay(&mk_pkt(A, None, 0x02, 1, t0), 5, t0, 0.0),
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

    // Malformed TTL=255 is capped to MAX_RELAY_TTL=7 -> outgoing <= 6 (and dense VoiceFrame <= 4)
    let voice = mk_pkt(A, None, MessageType::VoiceFrame.as_u8(), 255, t0 + 1);
    match relay.evaluate_relay(&voice, 10, t0, 0.0) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 4),
        other => panic!("expected Flood with dense-clamped TTL 4, got {other:?}"),
    }

    // Fragments are excluded from 5-minute packet dedup so stalled-stream resyncs are not blocked
    let bcast_frag = mk_pkt(A, None, MessageType::Fragment.as_u8(), 7, t0 + 100);
    match relay.evaluate_relay(&bcast_frag, 6, t0, 0.99) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 4),
        other => panic!("expected dense broadcast fragment Flood TTL 4, got {other:?}"),
    }
    match relay.evaluate_relay(&bcast_frag, 5, t0 + 1, 0.99) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 6),
        other => {
            panic!("expected sparse broadcast fragment Flood TTL 6 on re-delivery, got {other:?}")
        }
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

    // Source-route last hop with BROADCAST recipient must NOT ForwardUnicast to 0xFF..FF
    let bcast_routed = BitchatPacket {
        version: 2,
        packet_type: MessageType::Message.as_u8(),
        sender_id: A.to_vec(),
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        timestamp: t0 + 20,
        payload: vec![7, 7],
        signature: None,
        ttl: 5,
        route: Some(vec![B.to_vec()]),
        is_rsr: false,
        wire_payload: None,
    };
    match relay.evaluate_relay(&bcast_routed, 2, t0, 0.0) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 4),
        other => panic!("broadcast last-hop route must fall back to Flood, got {other:?}"),
    }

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

    // Deterministic flood control: NoiseHandshake and directed traffic NEVER probabilistically drop,
    // even at dense network_size=120 and random_unit=0.99 (matching iOS RelayController).
    assert!((adaptive_relay_probability(2, 120) - 0.40).abs() < 1e-9);
    let handshake = mk_pkt(A, Some(D), MessageType::NoiseHandshake.as_u8(), 7, t0 + 4);
    match relay.evaluate_relay(&handshake, 120, t0, 0.99) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 6),
        other => panic!("NoiseHandshake must always relay deterministically, got {other:?}"),
    }
    let directed_dm = mk_pkt(A, Some(D), MessageType::NoiseEncrypted.as_u8(), 7, t0 + 5);
    match relay.evaluate_relay(&directed_dm, 120, t0, 0.99) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 6),
        other => {
            panic!("directed NoiseEncrypted must always relay deterministically, got {other:?}")
        }
    }
    let low_ttl_msg = mk_pkt(A, None, 0x02, 3, t0 + 6);
    match relay.evaluate_relay(&low_ttl_msg, 120, t0, 0.99) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 2),
        other => panic!(
            "broadcast Message with TTL 3 must deterministically clamp to TTL 2, got {other:?}"
        ),
    }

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

    // Deduplicator capacity, TTL expiry, and monotonic sequence safety on same-ts re-insertion
    let mut dedup = PacketDeduplicator::new(2, 1_000);
    assert!(dedup.check_and_insert([1; 16], 100));
    assert!(!dedup.check_and_insert([1; 16], 200));
    assert!(dedup.check_and_insert([2; 16], 200));
    assert!(dedup.check_and_insert([3; 16], 300)); // evicts [1; 16]
    assert_eq!(dedup.len(), 2);
    assert!(dedup.check_and_insert([1; 16], 301));
    assert!(dedup.check_and_insert([2; 16], 1_500)); // expired past 1000ms

    // Monotonic seq prevents stale queue entry from evicting a fresh re-insertion at same timestamp
    let mut zero_ttl = PacketDeduplicator::new(2, 0);
    assert!(zero_ttl.check_and_insert([7; 16], 500));
    assert!(zero_ttl.check_and_insert([7; 16], 500)); // re-insert at same timestamp with ttl_ms=0
    assert_eq!(zero_ttl.len(), 1);
    let mut non_mono = PacketDeduplicator::new(2, 100);
    assert!(non_mono.check_and_insert([10; 16], 1_000));
    assert!(non_mono.check_and_insert([11; 16], 100)); // non-head older timestamp
                                                       // Re-inserting expired non-head [11; 16] at t=1_050 must NOT evict live [10; 16]!
    assert!(non_mono.check_and_insert([11; 16], 1_050));
    assert!(non_mono.contains(&[10; 16], 1_050));
    assert!(non_mono.contains(&[11; 16], 1_050));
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

    // Non-RSR packet (is_rsr == false) MUST be rejected even with an active unicast window!
    let mut non_rsr_pkt = msg_pkt.clone();
    non_rsr_pkt.is_rsr = false;
    tracker.register_unicast_request(B, t0);
    assert_eq!(
        tracker.validate_rsr(B, &non_rsr_pkt, None, t0 + 1_000),
        RsrValidation::Unsolicited
    );

    // Valid RSR accepted, slides activity window up to 300s max
    assert_eq!(
        tracker.validate_rsr(B, &msg_pkt, None, t0 + 20_000),
        RsrValidation::Accepted
    );
    // Backward clock jump must NOT rewind last_activity_ms
    assert_eq!(
        tracker.validate_rsr(B, &msg_pkt, None, t0 + 5_000),
        RsrValidation::Accepted
    );
    // Activity stayed at t0 + 20s (not rewound to t0 + 5s), so t0 + 45s is still within 30s!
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
        let out = engine.handle_sync_request(D, &empty_req, t1 + (i as u64) * 100);
        assert_eq!(out.len(), 1);
        assert!(out[0].is_rsr);
        assert_eq!(out[0].ttl, 0);
    }
    // 9th request within 30s is rate-limited
    assert!(engine
        .handle_sync_request(D, &empty_req, t1 + 5_000)
        .is_empty());
    // After 30s window passes, responses resume
    assert_eq!(
        engine
            .handle_sync_request(D, &empty_req, t1 + RSR_ACTIVITY_WINDOW_MS + 1_000)
            .len(),
        1
    );
}

#[test]
fn message_router_failover_receipts_courier_and_ttl_expiry() {
    let mut router = MessageRouter::default();
    let t0 = 2_000_000u64;

    // Content limits: plain 300B text rejected on BOTH BLE and Nostr; structured media marker
    // and Ed25519-co-signed [FAVORITED] acceptance fit Nostr (0x02) but NOT BLE/Courier (255B 0x01)
    let long_plain = "x".repeat(300);
    assert!(!transport_can_carry_content(
        TransportKind::BleMesh,
        &long_plain
    ));
    assert!(!transport_can_carry_content(
        TransportKind::Nostr,
        &long_plain
    ));
    let long_media = format!("[bitchat-media:v1:{}]", "m".repeat(281));
    assert!(!transport_can_carry_content(
        TransportKind::BleMesh,
        &long_media
    ));
    assert!(transport_can_carry_content(
        TransportKind::Nostr,
        &long_media
    ));
    let long_fav = format!(
        "[FAVORITED]:npub1test:noise:sign:sig:ed25519={}",
        "e".repeat(260)
    );
    assert!(!transport_can_carry_content(
        TransportKind::BleMesh,
        &long_fav
    ));
    assert!(transport_can_carry_content(TransportKind::Nostr, &long_fav));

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

    // 2b. Nostr MUST NOT arm a 4s failover timer (prevents Nostr <-> dead-BLE ping-pong over Tor!)
    assert!(router.tick(t0 + DEFAULT_FAILOVER_DELAY_MS * 2).is_empty());
    assert!(router.tick(t0 + DEFAULT_FAILOVER_DELAY_MS * 5).is_empty());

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

    // 5. Offline peer with bridge courier enabled requests bridge deposit; unconfirmed expires as DropMessage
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

    // 6. Confirmed bridge deposit or Nostr-accepted message silently retires at TTL expiry (never DropMessage)
    let mut r2 = MessageRouter::default();
    r2.set_bridge_courier_enabled(true);
    let _ = r2.send_private("bob", "m3", "bridge ok", t0).unwrap();
    let bridge_sent = r2.on_transport_sent("bob", "m3", TransportKind::BridgeCourier, None);
    assert_eq!(
        bridge_sent,
        vec![RouterCommand::UpdateStatus {
            peer_key: "bob".into(),
            message_id: "m3".into(),
            state: DeliveryState::Sent,
        }]
    );
    assert!(r2
        .tick(t0 + bitchat_protocol::DEFAULT_MESSAGE_TTL_MS + 1)
        .is_empty());
    assert_eq!(r2.pending_count(), 0);

    // 7. Standard NIP-17 Nostr OK with accepted_nostr_recipient == None retires outbox immediately
    r2.update_peer_reachability("carol", vec![reach[1]], t0);
    let _ = r2.send_private("carol", "m4", "nip17", t0).unwrap();
    assert_eq!(r2.pending_count(), 1);
    let ok_none = r2.on_transport_sent("carol", "m4", TransportKind::Nostr, None);
    assert_eq!(
        ok_none,
        vec![RouterCommand::UpdateStatus {
            peer_key: "carol".into(),
            message_id: "m4".into(),
            state: DeliveryState::Sent,
        }]
    );
    assert_eq!(r2.pending_count(), 0);

    // 8. Reachability refresh during healthy BLE window does NOT leak to Nostr;
    //    and BLE-only disconnect -> courier -> BLE reconnect retries on BLE!
    let mut r3 = MessageRouter::default();
    r3.update_peer_reachability("dave", reach.clone(), t0);
    let _ = r3.send_private("dave", "m5", "stay ble", t0).unwrap();
    // Benign reachability refresh at t0 + 1s (before 4s failover deadline) must NOT jump to Nostr!
    assert!(r3
        .update_peer_reachability("dave", reach.clone(), t0 + 1_000)
        .is_empty());

    let mut r4 = MessageRouter::default();
    r4.update_peer_reachability("eve", vec![reach[0]], t0);
    let _ = r4.send_private("eve", "m6", "reconnect me", t0).unwrap();
    // BLE disconnects -> falls back to courier and clears active_transport
    let fb = r4.update_peer_reachability("eve", vec![], t0 + 1_000);
    assert_eq!(fb.len(), 1);
    assert!(matches!(
        fb[0],
        RouterCommand::DepositToCourier {
            via_bridge: false,
            ..
        }
    ));
    // BLE reconnects -> MUST immediately retry on BLE!
    let retry = r4.update_peer_reachability("eve", vec![reach[0]], t0 + 2_000);
    assert_eq!(
        retry,
        vec![RouterCommand::SendViaTransport {
            peer_key: "eve".into(),
            message_id: "m6".into(),
            content: "reconnect me".into(),
            transport: TransportKind::BleMesh,
        }]
    );
}

fn live(transport: TransportKind) -> PeerReachability {
    PeerReachability {
        transport,
        connected: transport != TransportKind::Nostr,
        reachable: true,
        prompt: true,
        secure: true,
    }
}

/// Compact view of router output: transports used, couriers asked, statuses and drops.
fn summarize(cmds: Vec<RouterCommand>) -> Vec<String> {
    cmds.into_iter()
        .map(|c| match c {
            RouterCommand::SendViaTransport { transport, .. } => format!("send {transport:?}"),
            RouterCommand::DepositToCourier { via_bridge, .. } => format!("deposit {via_bridge}"),
            RouterCommand::UpdateStatus { state, .. } => format!("{state:?}"),
            RouterCommand::DropMessage { reason, .. } => format!("drop {reason:?}"),
        })
        .collect()
}

#[test]
fn graph_accepts_a_reset_clock_only_after_the_old_claim_expires() {
    let t0 = 1_000_000u64;
    let mut g = MeshTopologyGraph::default();
    g.update_from_announcement(B, None, Some(&[A]), true, t0, t0);
    assert!(g.update_from_announcement(A, None, Some(&[B]), true, 900_000_000, t0));
    let at_expiry = t0 + DEFAULT_TOPOLOGY_ENTRY_TTL_MS;
    assert!(!g.update_from_announcement(A, None, Some(&[C]), true, t0, at_expiry));
    assert!(g.update_from_announcement(A, None, Some(&[C]), true, t0, at_expiry + 1));
    g.update_from_announcement(C, None, Some(&[A]), true, t0, at_expiry + 1);
    assert!(g.has_confirmed_edge(A, C, at_expiry + 1));
}

#[test]
fn router_refreshes_back_off_instead_of_burning_attempts() {
    let ble = || vec![live(TransportKind::BleMesh)];
    let mut r = MessageRouter::default();
    r.update_peer_reachability("bob", ble(), 0);
    assert_eq!(
        summarize(r.send_private("bob", "m", "x", 0).unwrap()),
        ["send BleMesh"]
    );

    // Ten minutes of unchanged snapshots every five seconds.
    let mut sends = Vec::new();
    for now in (5_000..=600_000).step_by(5_000) {
        let mut out = summarize(r.tick(now));
        out.extend(summarize(r.update_peer_reachability("bob", ble(), now)));
        for line in out {
            match line.as_str() {
                "send BleMesh" => sends.push(now),
                other => assert_eq!(other, "deposit false"),
            }
        }
    }
    assert_eq!(sends, [10_000, 40_000, 100_000, 220_000, 520_000]);

    // A real reconnect is retried without waiting.
    r.update_peer_reachability("bob", vec![], 601_000);
    assert_eq!(
        summarize(r.update_peer_reachability("bob", ble(), 602_000)),
        ["send BleMesh"]
    );
}

#[test]
fn router_uses_mesh_but_not_nostr_or_couriers_after_nostr_accepts() {
    let mut r = MessageRouter::default();
    r.update_peer_reachability("bob", vec![live(TransportKind::Nostr)], 0);
    assert_eq!(
        summarize(r.send_private("bob", "m", "x", 0).unwrap()),
        ["send Nostr"]
    );
    assert_eq!(
        summarize(r.on_transport_sent("bob", "m", TransportKind::Nostr, Some("npub"))),
        ["Sent"]
    );
    let both = vec![live(TransportKind::BleMesh), live(TransportKind::Nostr)];
    assert_eq!(
        summarize(r.update_peer_reachability("bob", both, 1_000)),
        ["send BleMesh"]
    );
    // No acknowledgement: neither Nostr nor a courier takes over.
    assert!(r.tick(5_000).is_empty());
    assert!(r.update_peer_reachability("bob", vec![], 6_000).is_empty());

    // Running out of attempts on a flapping link does not fail an accepted message.
    for i in 0..50 {
        let now = 10_000 + i * 1_000;
        let ble = vec![live(TransportKind::BleMesh)];
        for line in summarize(r.update_peer_reachability("bob", ble, now)) {
            assert_eq!(line, "send BleMesh");
        }
        assert!(r
            .update_peer_reachability("bob", vec![], now + 500)
            .is_empty());
    }
    assert_eq!(r.pending_count(), 1);
    // A receipt after the silent expiry still counts, as does the read receipt after it, once each.
    assert!(r.tick(DEFAULT_MESSAGE_TTL_MS + 1).is_empty());
    assert_eq!(r.pending_count(), 0);
    assert_eq!(summarize(r.on_receipt("bob", "m", false)), ["Delivered"]);
    assert!(r.on_receipt("bob", "m", false).is_empty());
    assert_eq!(summarize(r.on_receipt("bob", "m", true)), ["Read"]);
    assert!(r.on_receipt("bob", "m", true).is_empty());
    assert!(r.on_receipt("bob", "unknown", true).is_empty());
}

#[test]
fn router_recovers_from_failed_handoffs() {
    let nostr = || vec![live(TransportKind::Nostr)];
    let mut r = MessageRouter::default();
    r.update_peer_reachability("bob", nostr(), 0);
    r.send_private("bob", "m", "x", 0).unwrap();
    // Failure reports for a transport that is not carrying the message change nothing.
    assert!(r
        .on_transport_failed("bob", "m", TransportKind::BleMesh, 1)
        .is_empty());
    assert!(r
        .on_transport_failed("bob", "other", TransportKind::Nostr, 1)
        .is_empty());
    assert_eq!(
        summarize(r.on_transport_failed("bob", "m", TransportKind::Nostr, 1)),
        ["deposit false"]
    );
    // The publish is retried after the Nostr backoff, not on every refresh.
    assert!(r
        .update_peer_reachability("bob", nostr(), 119_999)
        .is_empty());
    assert_eq!(
        summarize(r.update_peer_reachability("bob", nostr(), 120_000)),
        ["send Nostr"]
    );
    // So is one that never got an answer.
    assert!(r
        .update_peer_reachability("bob", nostr(), 719_999)
        .is_empty());
    assert_eq!(
        summarize(r.update_peer_reachability("bob", nostr(), 720_000)),
        ["send Nostr"]
    );

    // Two transports failing in turn cannot loop.
    let both = vec![live(TransportKind::BleMesh), live(TransportKind::Nostr)];
    r.update_peer_reachability("carol", both, 0);
    assert_eq!(
        summarize(r.send_private("carol", "m", "x", 0).unwrap()),
        ["send BleMesh"]
    );
    assert_eq!(
        summarize(r.on_transport_failed("carol", "m", TransportKind::BleMesh, 1)),
        ["send Nostr"]
    );
    assert_eq!(
        summarize(r.on_transport_failed("carol", "m", TransportKind::Nostr, 2)),
        ["deposit false"]
    );

    // Failed deposits give their slot back.
    r.set_bridge_courier_enabled(true);
    assert_eq!(
        summarize(r.send_private("dave", "m", "x", 0).unwrap()),
        ["deposit true"]
    );
    assert_eq!(
        summarize(r.on_transport_failed("dave", "m", TransportKind::BridgeCourier, 1)),
        ["deposit false"]
    );
    for now in 2..20 {
        assert!(r
            .on_transport_failed("dave", "m", TransportKind::Courier, now)
            .is_empty());
        r.set_bridge_courier_enabled(false);
        assert_eq!(
            summarize(r.update_peer_reachability("dave", vec![], now)),
            ["deposit false"]
        );
    }
}

#[test]
fn protocol_state_machines_boundary_eviction_disable_and_filter_checks() {
    use bitchat_protocol::{
        select_receipt_transport, DEFAULT_MESSAGE_TTL_MS, DEFAULT_ROUTE_FAILURE_COOLDOWN_MS,
        DEFAULT_TOPOLOGY_ENTRY_TTL_MS,
    };

    let t0 = 5_000_000u64;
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

    // 1. MeshTopologyGraph: remove_peer, prune_expired, nickname updates
    let mut graph = MeshTopologyGraph::default();
    assert!(graph.update_from_announcement(A, Some("alice"), Some(&[B]), true, 100, t0));
    assert!(!graph.update_from_announcement(A, Some("alice"), Some(&[B]), true, 100, t0)); // stale/unchanged
    assert!(graph.update_from_announcement(A, Some("alice2"), Some(&[B]), true, 100, t0)); // nickname changed
    assert!(graph.update_from_announcement(B, Some("bob"), Some(&[A, C]), true, 100, t0));
    assert!(graph.update_from_announcement(C, Some("carol"), Some(&[B]), true, 100, t0));
    assert!(graph.has_confirmed_edge(A, B, t0));
    assert_eq!(graph.find_source_route(A, C, 4, true, t0), Some(vec![B]));

    // remove_peer(B) tears down B's edges and removes B from snapshot
    graph.remove_peer(B);
    assert!(!graph.has_confirmed_edge(A, B, t0));
    assert_eq!(graph.find_source_route(A, C, 4, true, t0), None);
    assert!(graph.snapshot(t0).nodes.iter().all(|n| n.peer_id != B));

    // prune_expired physically evicts expired claims, v2 flags, and route failure cooldowns
    graph.record_route_failure(A, C, t0);
    assert!(graph.has_recent_route_failure(A, C, t0 + DEFAULT_ROUTE_FAILURE_COOLDOWN_MS - 1));
    graph.prune_expired(t0 + DEFAULT_TOPOLOGY_ENTRY_TTL_MS + 1);
    assert!(graph
        .snapshot(t0 + DEFAULT_TOPOLOGY_ENTRY_TTL_MS + 1)
        .edges
        .is_empty());
    // Querying back at t0 confirms internal maps were physically evicted (not merely filtered lazily)
    assert!(!graph.is_v2_capable(A, t0));
    assert!(!graph.has_recent_route_failure(A, C, t0));
    assert!(graph.update_from_announcement(A, None, Some(&[C]), false, 50, t0));

    // 2. RelayEngine: set_relay_enabled, deduplicator_mut, PacketDeduplicator::{contains, is_empty, prune_expired},
    //    VoiceFrame TTL cap boundary (net == 6 vs 7, non-VoiceFrame at net == 10), all adaptive flood tiers
    let mut dedup = PacketDeduplicator::new(4, 1_000);
    assert!(dedup.is_empty());
    assert!(!dedup.contains(&[9; 16], 100));
    assert!(dedup.check_and_insert([9; 16], 100));
    assert!(!dedup.is_empty());
    assert!(dedup.contains(&[9; 16], 1_099));
    assert!(!dedup.contains(&[9; 16], 1_100));
    dedup.prune_expired(1_100);
    assert!(dedup.is_empty());

    let mut relay = RelayEngine::new(B);
    assert!(relay.is_relay_enabled());
    relay.set_relay_enabled(false);
    assert!(!relay.is_relay_enabled());
    let p_disabled = mk_pkt(A, None, MessageType::Message.as_u8(), 5, t0);
    assert_eq!(
        relay.evaluate_relay(&p_disabled, 5, t0, 0.0),
        RelayDecision::Drop(DropReason::RelayDisabled)
    );
    // Disabled relay MUST NOT poison the deduplicator cache
    assert!(relay.deduplicator_mut().is_empty());
    relay.set_relay_enabled(true);

    // VoiceFrame: incoming TTL capped at 7; NOT dense-clamped at degree=5 (-> 6), clamped at degree=6 (-> 4)
    let v_small = mk_pkt(A, None, MessageType::VoiceFrame.as_u8(), 9, t0 + 1);
    match relay.evaluate_relay(&v_small, 5, t0 + 1, 0.0) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 6),
        other => panic!("expected Flood TTL 6 at degree=5, got {other:?}"),
    }
    let v_large = mk_pkt(A, None, MessageType::VoiceFrame.as_u8(), 9, t0 + 2);
    match relay.evaluate_relay(&v_large, 6, t0 + 2, 0.0) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 4),
        other => panic!("expected Flood TTL 4 at degree=6, got {other:?}"),
    }
    // General broadcast clamping by degree: <=2 gets 6, 3..=5 Announce gets 6 vs Message gets 5, >=6 gets 4
    let m_sparse = mk_pkt(A, None, MessageType::Message.as_u8(), 9, t0 + 3);
    match relay.evaluate_relay(&m_sparse, 2, t0 + 3, 0.0) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 6),
        other => panic!("expected sparse Message Flood TTL 6, got {other:?}"),
    }
    let m_mid = mk_pkt(A, None, MessageType::Message.as_u8(), 9, t0 + 4);
    match relay.evaluate_relay(&m_mid, 4, t0 + 4, 0.0) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 5),
        other => panic!("expected mid-degree Message Flood TTL 5, got {other:?}"),
    }
    let ann_mid = mk_pkt(A, None, MessageType::Announce.as_u8(), 9, t0 + 5);
    match relay.evaluate_relay(&ann_mid, 4, t0 + 5, 0.0) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 6),
        other => panic!("expected mid-degree Announce Flood TTL 6, got {other:?}"),
    }
    let m_dense = mk_pkt(A, None, MessageType::Message.as_u8(), 9, t0 + 6);
    match relay.evaluate_relay(&m_dense, 10, t0 + 6, 0.0) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 4),
        other => panic!("expected dense Message Flood TTL 4, got {other:?}"),
    }

    // Legacy adaptive_relay_probability helper tiers remain intact for API compatibility
    assert!((adaptive_relay_probability(4, 200) - 1.0).abs() < 1e-9);
    assert!((adaptive_relay_probability(2, 10) - 1.0).abs() < 1e-9);
    assert!((adaptive_relay_probability(2, 11) - 0.85).abs() < 1e-9);
    assert!((adaptive_relay_probability(2, 30) - 0.85).abs() < 1e-9);
    assert!((adaptive_relay_probability(2, 31) - 0.70).abs() < 1e-9);
    assert!((adaptive_relay_probability(2, 50) - 0.70).abs() < 1e-9);
    assert!((adaptive_relay_probability(2, 51) - 0.55).abs() < 1e-9);
    assert!((adaptive_relay_probability(2, 100) - 0.55).abs() < 1e-9);
    assert!((adaptive_relay_probability(2, 101) - 0.40).abs() < 1e-9);
    let exact_prob_pkt = mk_pkt(A, None, MessageType::Message.as_u8(), 3, t0 + 7);
    match relay.evaluate_relay(&exact_prob_pkt, 120, t0 + 7, 0.40) {
        RelayDecision::Flood { packet } => assert_eq!(packet.ttl, 2),
        other => panic!("deterministic flood must relay TTL 3 -> 2, got {other:?}"),
    }

    // 3. select_receipt_transport priority order & nostr_allowed enforcement + MessageRouter::set_nostr_allowed
    let only_nostr = [PeerReachability {
        transport: TransportKind::Nostr,
        connected: true,
        reachable: true,
        prompt: true,
        secure: true,
    }];
    assert_eq!(
        select_receipt_transport(&only_nostr, true),
        Some(TransportKind::Nostr)
    );
    assert_eq!(select_receipt_transport(&only_nostr, false), None);

    let priority_mix = [
        PeerReachability {
            transport: TransportKind::Courier,
            connected: false,
            reachable: true,
            prompt: true,
            secure: false,
        },
        PeerReachability {
            transport: TransportKind::WifiAware,
            connected: true,
            reachable: false,
            prompt: false,
            secure: false,
        },
        PeerReachability {
            transport: TransportKind::BleMesh,
            connected: false,
            reachable: true,
            prompt: false,
            secure: true,
        },
    ];
    // reachable && secure wins over connected and prompt
    assert_eq!(
        select_receipt_transport(&priority_mix, false),
        Some(TransportKind::BleMesh)
    );
    // Without secure reachable, connected wins over prompt
    assert_eq!(
        select_receipt_transport(&priority_mix[..2], false),
        Some(TransportKind::WifiAware)
    );
    // Without secure or connected, prompt reachable is selected
    assert_eq!(
        select_receipt_transport(&priority_mix[..1], false),
        Some(TransportKind::Courier)
    );

    let mut router = MessageRouter::default();
    router.set_nostr_allowed(false);
    router.update_peer_reachability("bob", only_nostr.to_vec(), t0);
    let cmds = router
        .send_private("bob", "no-nostr-1", "hello", t0)
        .unwrap();
    assert_eq!(router.pending_count(), 1);
    // Because nostr_allowed == false, MUST deposit to courier rather than sending via Nostr!
    assert_eq!(
        cmds,
        vec![RouterCommand::DepositToCourier {
            peer_key: "bob".into(),
            message_id: "no-nostr-1".into(),
            content: "hello".into(),
            via_bridge: false,
        }]
    );
    // Courier acceptance sets Carried (not Sent)
    assert_eq!(
        router.on_transport_sent("bob", "no-nostr-1", TransportKind::Courier, None),
        vec![RouterCommand::UpdateStatus {
            peer_key: "bob".into(),
            message_id: "no-nostr-1".into(),
            state: DeliveryState::Carried,
        }]
    );
    // Exact TTL boundary still pending; +1 expires
    assert!(router.tick(t0 + DEFAULT_MESSAGE_TTL_MS).is_empty());
    assert_eq!(router.pending_count(), 1);
    assert_eq!(router.tick(t0 + DEFAULT_MESSAGE_TTL_MS + 1).len(), 1);
    assert_eq!(router.pending_count(), 0);

    // 4. GossipSyncEngine: tracker(), capacity eviction (enforce_packet_capacity),
    //    since_timestamp cutoff, and targeted fragment_id_filter excluding non-matching streams!
    let mut sync = GossipSyncEngine::new(
        A,
        SyncConfig {
            seen_capacity: 2,
            gcs_max_bytes: 256,
            gcs_target_fpr: 0.01,
            max_announcement_age_ms: 180_000,
        },
    );
    // Verify tracker() aliases tracker_mut() and registers unicast windows properly
    let tracker_ptr: *const RequestSyncTracker = sync.tracker();
    let tracker_mut_ptr: *const RequestSyncTracker = sync.tracker_mut();
    assert_eq!(tracker_ptr, tracker_mut_ptr);
    sync.tracker_mut().register_unicast_request(B, t0);
    assert_eq!(
        sync.tracker_mut().validate_rsr(
            B,
            &BitchatPacket {
                version: 1,
                packet_type: MessageType::Message.as_u8(),
                sender_id: B.to_vec(),
                recipient_id: None,
                timestamp: t0,
                payload: b"ok".to_vec(),
                signature: None,
                ttl: 0,
                route: None,
                is_rsr: true,
                wire_payload: None,
            },
            None,
            t0 + 100
        ),
        RsrValidation::Accepted
    );

    // Insert 4 public messages into seen_capacity=2 store -> oldest 2 evicted!
    for i in 0..4u64 {
        let mut p = mk_pkt(C, None, MessageType::Message.as_u8(), 5, t0 + i * 1_000);
        p.payload = format!("msg-{i}").into_bytes();
        assert!(sync.on_public_packet_seen(p));
    }
    let empty_req = bitchat_wire::RequestSyncPacket {
        p: 8,
        m: 1,
        data: vec![],
        types: Some(bitchat_wire::SyncTypeFlags::MESSAGE),
        since_timestamp: None,
        fragment_id_filter: None,
    };
    let served = sync.handle_sync_request(B, &empty_req, t0 + 5_000);
    assert_eq!(
        served.len(),
        2,
        "enforce_packet_capacity must cap store at 2"
    );

    // since_timestamp filters out packets strictly older than cutoff
    let since_req = bitchat_wire::RequestSyncPacket {
        since_timestamp: Some(t0 + 3_000),
        ..empty_req.clone()
    };
    let served_since = sync.handle_sync_request(B, &since_req, t0 + 5_100);
    assert_eq!(served_since.len(), 1);
    assert_eq!(served_since[0].payload, b"msg-3");

    // Targeted fragment_id_filter serves ONLY matching fragment stream, never other streams
    let mut frag_sync = GossipSyncEngine::new(A, SyncConfig::default());
    let fid_wanted = [0xaa; 8];
    let fid_other = [0xbb; 8];
    for (fid, ts) in [(fid_wanted, t0 + 10), (fid_other, t0 + 20)] {
        let fp = bitchat_wire::FragmentPayload {
            fragment_id: fid,
            index: 0,
            total: 2,
            original_type: MessageType::FileTransfer.as_u8(),
            data: vec![1, 2, 3],
        };
        let pkt = BitchatPacket {
            version: 1,
            packet_type: MessageType::Fragment.as_u8(),
            sender_id: C.to_vec(),
            recipient_id: None,
            timestamp: ts,
            payload: fp.encode().unwrap(),
            signature: None,
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };
        assert!(frag_sync.on_public_packet_seen(pkt));
    }
    let frag_req = bitchat_wire::RequestSyncPacket {
        p: 8,
        m: 1,
        data: vec![],
        types: Some(bitchat_wire::SyncTypeFlags::FRAGMENT),
        since_timestamp: None,
        fragment_id_filter: Some("aaaaaaaaaaaaaaaa".into()),
    };
    let frag_served = frag_sync.handle_sync_request(B, &frag_req, t0 + 50);
    assert_eq!(frag_served.len(), 1);
    let dec_frag = bitchat_wire::FragmentPayload::decode(&frag_served[0].payload).unwrap();
    assert_eq!(dec_frag.fragment_id, fid_wanted);

    // 5. Audit regression checks for GossipSyncEngine & select_receipt_transport:
    //    (a) build_sync_request computes since_timestamp against UNTRUNCATED candidates
    let mut cursor_sync = GossipSyncEngine::new(
        A,
        SyncConfig {
            seen_capacity: 5,
            gcs_max_bytes: 400,
            gcs_target_fpr: 0.01,
            max_announcement_age_ms: 180_000,
        },
    );
    // Insert 5 messages + 2 older file transfers = 7 non-announce candidates > seen_capacity(5).
    for i in 0..5u64 {
        let mut p = mk_pkt(
            C,
            None,
            MessageType::Message.as_u8(),
            5,
            t0 + 1_000 + i * 1_000,
        );
        p.payload = format!("cursor-{i}").into_bytes();
        assert!(cursor_sync.on_public_packet_seen(p));
    }
    for (peer, ts) in [(B, t0 + 500), (D, t0 + 600)] {
        let mut ft = mk_pkt(peer, None, MessageType::FileTransfer.as_u8(), 5, ts);
        ft.payload = vec![peer[0]; 8];
        assert!(cursor_sync.on_public_packet_seen(ft));
    }
    let cursor_req_pkt = cursor_sync
        .build_sync_request(
            Some(B),
            Some(SyncTypeFlags::PUBLIC_MESSAGES.union(SyncTypeFlags::FILE_TRANSFER)),
            Some(&[]), // empty fragment_id_filter normalized to None!
            t0 + 10_000,
        )
        .unwrap();
    let cursor_req = RequestSyncPacket::decode(&cursor_req_pkt.payload).unwrap();
    assert!(cursor_req.fragment_id_filter.is_none());
    // 7 non-announce candidates > limit 5 -> oldest included non-announce is t0 + 1_000!
    assert_eq!(cursor_req.since_timestamp, Some(t0 + 1_000));

    //    (b) handle_sync_request: types==None defaults strictly to PUBLIC_MESSAGES (Announce | Message),
    //        exempts Announce & PrekeyBundle from since_timestamp, and scopes fragment_id_filter to Fragment only!
    let mut policy_sync = GossipSyncEngine::new(A, SyncConfig::default());
    let old_ann = mk_pkt(C, None, MessageType::Announce.as_u8(), 5, t0 + 10);
    let old_prekey = prekey_packet(C, 0x77, t0 + 20);
    let old_msg = mk_pkt(C, None, MessageType::Message.as_u8(), 5, t0 + 30);
    let new_msg = mk_pkt(C, None, MessageType::Message.as_u8(), 5, t0 + 5_000);
    let file_pkt = mk_pkt(C, None, MessageType::FileTransfer.as_u8(), 5, t0 + 5_100);
    assert!(policy_sync.on_public_packet_seen(old_ann));
    assert!(policy_sync.on_public_packet_seen(old_prekey));
    assert!(policy_sync.on_public_packet_seen(old_msg));
    assert!(policy_sync.on_public_packet_seen(new_msg));
    assert!(policy_sync.on_public_packet_seen(file_pkt));

    // Legacy request (types: None) serves ONLY Announce + Message (never FileTransfer or PrekeyBundle),
    // and Announce is EXEMPT from since_timestamp!
    let legacy_req = RequestSyncPacket {
        p: 8,
        m: 1,
        data: vec![],
        types: None,
        since_timestamp: Some(t0 + 1_000),
        fragment_id_filter: None,
    };
    let legacy_served = policy_sync.handle_sync_request(B, &legacy_req, t0 + 6_000);
    let legacy_types: Vec<u8> = legacy_served.iter().map(|p| p.packet_type).collect();
    assert_eq!(
        legacy_types,
        vec![MessageType::Announce.as_u8(), MessageType::Message.as_u8()]
    );

    // PrekeyBundle is ALSO exempt from since_timestamp when requested
    let prekey_req = RequestSyncPacket {
        p: 8,
        m: 1,
        data: vec![],
        types: Some(SyncTypeFlags::PREKEY_BUNDLE),
        since_timestamp: Some(t0 + 1_000),
        fragment_id_filter: None,
    };
    let prekey_served = policy_sync.handle_sync_request(B, &prekey_req, t0 + 6_000);
    assert_eq!(prekey_served.len(), 1);
    assert_eq!(
        prekey_served[0].packet_type,
        MessageType::PrekeyBundle.as_u8()
    );

    // Combined ANNOUNCE | FRAGMENT with fragment_id_filter still serves Announce!
    let combined_req = RequestSyncPacket {
        p: 8,
        m: 1,
        data: vec![],
        types: Some(SyncTypeFlags::ANNOUNCE.union(SyncTypeFlags::FRAGMENT)),
        since_timestamp: None,
        fragment_id_filter: Some("aaaaaaaaaaaaaaaa".into()),
    };
    let combined_served = policy_sync.handle_sync_request(B, &combined_req, t0 + 6_000);
    assert_eq!(combined_served.len(), 1);
    assert_eq!(
        combined_served[0].packet_type,
        MessageType::Announce.as_u8()
    );

    //    (c) select_receipt_transport: live Nostr beats stale disconnected BLE!
    let stale_ble_and_nostr = [
        PeerReachability {
            transport: TransportKind::BleMesh,
            connected: false,
            reachable: true,
            prompt: false,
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
    assert_eq!(
        select_receipt_transport(&stale_ble_and_nostr, true),
        Some(TransportKind::Nostr)
    );
    assert_eq!(
        select_receipt_transport(&stale_ble_and_nostr, false),
        Some(TransportKind::BleMesh)
    );
}

#[test]
fn gossip_android_dependency_closure_historical_orphan_and_router_policy() {
    use bitchat_protocol::{
        group_message_has_envelope_shape, group_message_is_acceptable,
        group_message_is_silent_telemetry, handshake_retry_backoff_ms, is_fresh_broadcast_packet,
        outbox_entry_is_due, outbox_entry_is_expired, outbox_retry_backoff_ms, select_dm_route,
        DirectMessageDecision, NostrRouteKind, DEFAULT_MAX_SEND_ATTEMPTS, DEFAULT_MESSAGE_TTL_MS,
        PUBLIC_MESSAGE_MAX_AGE_MS, STALE_PEER_TIMEOUT_MS,
    };

    let now = 1_700_000_000_000u64;
    let mk_msg = |sender: [u8; 8], ts: u64, text: &str| BitchatPacket {
        version: 1,
        packet_type: MessageType::Message.as_u8(),
        sender_id: sender.to_vec(),
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        timestamp: ts,
        payload: text.as_bytes().to_vec(),
        signature: Some(vec![0x33; 64]),
        ttl: 7,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    let mk_ann = |sender: [u8; 8], ts: u64, ttl: u8| BitchatPacket {
        version: 1,
        packet_type: MessageType::Announce.as_u8(),
        sender_id: sender.to_vec(),
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        timestamp: ts,
        payload: vec![1, 2, 3],
        signature: Some(vec![0x44; 64]),
        ttl,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };

    // 1. Dependency-closed snapshot breaks cleanly on capacity boundary (no holes in sinceTimestamp)
    let mut engine = GossipSyncEngine::new(
        A,
        SyncConfig {
            seen_capacity: 10,
            gcs_max_bytes: 400,
            gcs_target_fpr: 0.01,
            max_announcement_age_ms: STALE_PEER_TIMEOUT_MS,
        },
    );
    let ann_b = mk_ann(B, now - 10_000, 7);
    let ann_c = mk_ann(C, now - 9_000, 7);
    let msg_b_old = mk_msg(B, now - 5_000, "b-old");
    let msg_c = mk_msg(C, now - 2_000, "c-mid");
    let msg_b_new = mk_msg(B, now - 1_000, "b-new");
    for p in [&ann_b, &ann_c, &msg_b_old, &msg_c, &msg_b_new] {
        assert!(
            engine
                .on_public_packet_seen_at(p.clone(), now, 100, Some(10))
                .accepted
        );
    }

    let snap = engine
        .build_gcs_request_payload(SyncTypeFlags::PUBLIC_MESSAGES, 3, 400, 0.01, now)
        .unwrap();
    assert_eq!(snap.since_timestamp, Some(msg_b_new.timestamp));

    // limit == 1 fallback admits newest message instead of emitting an empty filter
    let snap1 = engine
        .build_gcs_request_payload(SyncTypeFlags::PUBLIC_MESSAGES, 1, 400, 0.01, now)
        .unwrap();
    assert_eq!(snap1.since_timestamp, Some(msg_b_new.timestamp));
    assert_eq!(snap1.included_count, 1);

    // 2. Orphan TTL=0 historical announce flood cannot evict departed sender with cached 6h message
    let mut hist_engine = GossipSyncEngine::new(A, SyncConfig::default());
    let two_hours_ago = now - 2 * 60 * 60 * 1_000;
    let departed = mk_ann(B, two_hours_ago, 0);
    let dep_msg = mk_msg(B, two_hours_ago + 500, "departed-msg");
    assert!(
        hist_engine
            .on_public_packet_seen_at(departed, now, 100, Some(100))
            .accepted
    );
    assert!(
        hist_engine
            .on_public_packet_seen_at(dep_msg, now, 100, Some(100))
            .accepted
    );
    for i in 1u16..=150 {
        let mut orphan_id = [0xff; 8];
        orphan_id[6..8].copy_from_slice(&i.to_be_bytes());
        let orphan = mk_ann(
            orphan_id,
            now - STALE_PEER_TIMEOUT_MS - 60_000 + i as u64,
            0,
        );
        hist_engine.on_public_packet_seen_at(orphan, now, 200 + i as u64, Some(100));
    }
    let empty_req = RequestSyncPacket {
        p: 8,
        m: 1,
        data: vec![],
        types: Some(SyncTypeFlags::PUBLIC_MESSAGES),
        since_timestamp: None,
        fragment_id_filter: None,
    };
    let plan = hist_engine.plan_sync_response(D, &empty_req, now, true, 500);
    assert_eq!(plan.packets.len(), 2);
    assert_eq!(plan.packets[0].packet_type, MessageType::Announce.as_u8());
    assert_eq!(plan.packets[0].sender_id, B.to_vec());
    assert_eq!(plan.packets[1].packet_type, MessageType::Message.as_u8());

    // 3. Unannounced message retry cap (2) and reset on announce arrival
    let mut unann = GossipSyncEngine::new(A, SyncConfig::default());
    let orphan_msg = mk_msg(C, now - 1_000, "no-announce-yet");
    assert!(
        unann
            .on_public_packet_seen_at(orphan_msg, now, 100, Some(100))
            .accepted
    );
    assert_eq!(
        unann
            .plan_sync_response(D, &empty_req, now, false, 100)
            .packets
            .len(),
        1
    );
    assert_eq!(
        unann
            .plan_sync_response(D, &empty_req, now, false, 100)
            .packets
            .len(),
        1
    );
    assert_eq!(
        unann
            .plan_sync_response(D, &empty_req, now, false, 100)
            .packets
            .len(),
        0
    );
    // Announce arrives -> clears unannounced cap and serves [ANNOUNCE, MESSAGE]
    assert!(
        unann
            .on_public_packet_seen_at(mk_ann(C, now, 7), now, 200, Some(100))
            .accepted
    );
    let after_ann = unann.plan_sync_response(D, &empty_req, now, false, 200);
    assert_eq!(after_ann.packets.len(), 2);
    assert_eq!(
        after_ann.packets[0].packet_type,
        MessageType::Announce.as_u8()
    );

    // 4. GroupMessage envelope shape & silent telemetry exclusion
    let mut env = Vec::new();
    env.extend_from_slice(&[0x01, 0x00, 16]);
    env.extend_from_slice(&[0xaa; 16]);
    env.extend_from_slice(&[0x02, 0x00, 4]);
    env.extend_from_slice(&1u32.to_be_bytes());
    env.extend_from_slice(&[0x03, 0x00, 12]);
    env.extend_from_slice(&[0xbb; 12]);
    env.extend_from_slice(&[0x04, 0x00, 20]);
    env.extend_from_slice(&[0xcc; 20]);
    assert!(group_message_has_envelope_shape(&env));
    assert!(!group_message_is_silent_telemetry(&env));

    let mut silent_env = env.clone();
    silent_env.extend_from_slice(&[0x05, 0x00, 1, 0x01]);
    assert!(group_message_has_envelope_shape(&silent_env));
    assert!(group_message_is_silent_telemetry(&silent_env));

    let silent_pkt = BitchatPacket {
        version: 1,
        packet_type: MessageType::GroupMessage.as_u8(),
        sender_id: B.to_vec(),
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        timestamp: now,
        payload: silent_env,
        signature: None,
        ttl: 5,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    assert!(group_message_is_acceptable(&silent_pkt, now));
    assert!(
        !unann
            .on_public_packet_seen_at(silent_pkt, now, 300, Some(100))
            .accepted
    );
    assert!(is_fresh_broadcast_packet(
        &mk_msg(B, now - PUBLIC_MESSAGE_MAX_AGE_MS, "edge"),
        now
    ));
    assert!(!is_fresh_broadcast_packet(
        &mk_msg(B, now - PUBLIC_MESSAGE_MAX_AGE_MS - 1, "old"),
        now
    ));

    // 5. Outbox retry backoff, expiry, and DM route policy
    assert_eq!(outbox_retry_backoff_ms(0, false), 0);
    assert_eq!(outbox_retry_backoff_ms(1, false), 10_000);
    assert_eq!(outbox_retry_backoff_ms(1, true), 120_000);
    assert_eq!(handshake_retry_backoff_ms(0), 5_000);
    assert_eq!(handshake_retry_backoff_ms(99), 60_000);
    assert!(outbox_entry_is_due(
        0,
        0,
        false,
        now,
        false,
        DEFAULT_MAX_SEND_ATTEMPTS
    ));
    assert!(!outbox_entry_is_due(
        1,
        now,
        false,
        now + 9_999,
        false,
        DEFAULT_MAX_SEND_ATTEMPTS
    ));
    assert!(outbox_entry_is_due(
        1,
        now,
        false,
        now + 10_000,
        false,
        DEFAULT_MAX_SEND_ATTEMPTS
    ));
    // Exhausted mesh expires after final backoff window; Nostr waits full 24h TTL
    assert!(outbox_entry_is_expired(
        now,
        DEFAULT_MAX_SEND_ATTEMPTS,
        now,
        false,
        now + 1_800_000,
        DEFAULT_MESSAGE_TTL_MS,
        DEFAULT_MAX_SEND_ATTEMPTS,
    ));
    assert!(!outbox_entry_is_expired(
        now,
        DEFAULT_MAX_SEND_ATTEMPTS,
        now,
        true,
        now + 1_800_000,
        DEFAULT_MESSAGE_TTL_MS,
        DEFAULT_MAX_SEND_ATTEMPTS,
    ));
    assert_eq!(
        select_dm_route(
            false,
            true,
            NostrRouteKind::StandardNip17Plaintext,
            &"x".repeat(16_385)
        ),
        DirectMessageDecision::DropOversized
    );
    assert_eq!(
        select_dm_route(false, true, NostrRouteKind::BitChatAcked, "hi"),
        DirectMessageDecision::SendBitChatNostr
    );
}
