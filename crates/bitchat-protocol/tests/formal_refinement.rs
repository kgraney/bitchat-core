//! Layer 3: Spec-to-Code Refinement & Differential Oracle tests for `bitchat-protocol`.
//!
//! Directly checks every safety invariant from:
//! - `formal/tla/SourceRouting.tla`
//! - `formal/tla/RequestSyncRSR.tla`
//! - `formal/tla/MessageRouter.tla`
//!
//! Each property verifies the production Rust state machines over randomized adversarial traces.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use bitchat_protocol::{
    is_gossip_syncable_type, DeliveryState, DropReason, GossipSyncEngine, MeshTopologyGraph,
    MessageRouter, PeerIdBytes, PeerReachability, RelayDecision, RelayEngine, RequestSyncTracker,
    RouterCommand, RsrValidation, SyncConfig, TransportKind, DEFAULT_FAILOVER_DELAY_MS,
    DEFAULT_MAX_COURIERS_PER_MESSAGE, DEFAULT_MAX_SEND_ATTEMPTS, DEFAULT_MESSAGE_TTL_MS,
    RSR_ACTIVITY_WINDOW_MS, RSR_BROADCAST_WINDOW_MS, RSR_MAX_RESPONSE_LIFETIME_MS,
    STANDARD_TIMESTAMP_SKEW_MS,
};
use bitchat_wire::{
    compute_packet_id, gcs_contains_id, gcs_decode_to_sorted_set, BitchatPacket, MessageType,
    RequestSyncPacket, BROADCAST_RECIPIENT_ID,
};
use proptest::prelude::*;

const PEERS: [PeerIdBytes; 5] = [[1; 8], [2; 8], [3; 8], [4; 8], [5; 8]];

// ---------------------------------------------------------------------------
// 1. SourceRouting.tla Refinement & Differential BFS Oracle
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum GraphAction {
    Announce {
        origin_idx: usize,
        neighbor_mask: u8,
        v2_cap: bool,
    },
    RecordFailure {
        src_idx: usize,
        dst_idx: usize,
    },
    RemovePeer(usize),
    AdvanceMs(u64),
}

fn arb_graph_action() -> impl Strategy<Value = GraphAction> {
    prop_oneof![
        (0usize..5, 0u8..32, any::<bool>()).prop_map(|(origin_idx, neighbor_mask, v2_cap)| {
            GraphAction::Announce {
                origin_idx,
                neighbor_mask,
                v2_cap,
            }
        }),
        (0usize..5, 0usize..5)
            .prop_map(|(src_idx, dst_idx)| GraphAction::RecordFailure { src_idx, dst_idx }),
        (0usize..5).prop_map(GraphAction::RemovePeer),
        (100u64..35_000u64).prop_map(GraphAction::AdvanceMs),
    ]
}

fn oracle_shortest_path_exists(
    graph: &MeshTopologyGraph,
    from: PeerIdBytes,
    to: PeerIdBytes,
    max_hops: usize,
    now_ms: u64,
) -> bool {
    if from == to || graph.has_confirmed_edge(from, to, now_ms) || !graph.is_v2_capable(to, now_ms)
    {
        return false;
    }
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(from);
    queue.push_back((from, 0usize));
    while let Some((curr, depth)) = queue.pop_front() {
        for &next in &PEERS {
            if !graph.has_confirmed_edge(curr, next, now_ms) {
                continue;
            }
            if next == to {
                return depth >= 1 && depth <= max_hops;
            }
            if depth < max_hops && graph.is_v2_capable(next, now_ms) && visited.insert(next) {
                queue.push_back((next, depth + 1));
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// 2. RequestSyncRSR.tla Refinement Actions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum RsrAction {
    RegisterUnicast(usize),
    RegisterBroadcast,
    ValidateRsr {
        responder_idx: usize,
        packet_type: u8,
        directed: bool,
        is_rsr: bool,
        ts_offset: i64,
    },
    AdvanceMs(u64),
}

fn arb_rsr_action() -> impl Strategy<Value = RsrAction> {
    let pkt_type = prop_oneof![
        Just(MessageType::Announce.as_u8()),
        Just(MessageType::Message.as_u8()),
        Just(MessageType::FileTransfer.as_u8()),
        Just(MessageType::Leave.as_u8()),
        Just(MessageType::NoiseEncrypted.as_u8()),
        Just(MessageType::RequestSync.as_u8()),
        Just(MessageType::VoiceFrame.as_u8()),
    ];
    prop_oneof![
        (0usize..3).prop_map(RsrAction::RegisterUnicast),
        Just(RsrAction::RegisterBroadcast),
        (
            0usize..3,
            pkt_type,
            any::<bool>(),
            any::<bool>(),
            -300_000i64..300_000i64
        )
            .prop_map(
                |(responder_idx, packet_type, directed, is_rsr, ts_offset)| {
                    RsrAction::ValidateRsr {
                        responder_idx,
                        packet_type,
                        directed,
                        is_rsr,
                        ts_offset,
                    }
                }
            ),
        (1_000u64..100_000u64).prop_map(RsrAction::AdvanceMs),
    ]
}

// ---------------------------------------------------------------------------
// 3. MessageRouter.tla Refinement Actions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum RouterAction {
    SetReachability {
        ble: bool,
        nostr: bool,
        nostr_allowed: bool,
        bridge: bool,
    },
    OnTransportFailed(u8),
    OnTransportSent(u8),
    OnReceipt(bool),
    Tick(u64),
}

fn arb_router_action() -> impl Strategy<Value = RouterAction> {
    prop_oneof![
        (any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()).prop_map(
            |(ble, nostr, nostr_allowed, bridge)| RouterAction::SetReachability {
                ble,
                nostr,
                nostr_allowed,
                bridge,
            }
        ),
        (0u8..4).prop_map(RouterAction::OnTransportSent),
        (0u8..4).prop_map(RouterAction::OnTransportFailed),
        any::<bool>().prop_map(RouterAction::OnReceipt),
        (500u64..10_000_000u64).prop_map(RouterAction::Tick),
    ]
}

proptest! {
    /// Refinement of `SourceRouting.tla`: checks confirmed-edge symmetry/irreflexivity,
    /// all 6 origination gates, loop-free routes, and RelayEngine TTL progress.
    #[test]
    fn prop_source_routing_refines_tla_invariants(
        actions in prop::collection::vec(arb_graph_action(), 1..40),
    ) {
        let mut graph = MeshTopologyGraph::default();
        let mut now_ms = 1_000_000u64;
        let mut pkt_ts = 1_000_000u64;

        for action in actions {
            match action {
                GraphAction::Announce { origin_idx, neighbor_mask, v2_cap } => {
                    pkt_ts += 10;
                    let mut neighbors = Vec::new();
                    for (bit, &peer) in PEERS.iter().enumerate() {
                        if (neighbor_mask & (1 << bit)) != 0 {
                            neighbors.push(peer);
                        }
                    }
                    graph.update_from_announcement(
                        PEERS[origin_idx],
                        None,
                        Some(&neighbors),
                        v2_cap,
                        pkt_ts,
                        now_ms,
                    );
                }
                GraphAction::RecordFailure { src_idx, dst_idx } => {
                    graph.record_route_failure(PEERS[src_idx], PEERS[dst_idx], now_ms);
                }
                GraphAction::RemovePeer(idx) => {
                    graph.remove_peer(PEERS[idx]);
                }
                GraphAction::AdvanceMs(dt) => {
                    now_ms += dt;
                }
            }

            // InvConfirmedEdgesSymmetricAndIrreflexive
            for &u in &PEERS {
                prop_assert!(!graph.has_confirmed_edge(u, u, now_ms));
                for &v in &PEERS {
                    prop_assert_eq!(
                        graph.has_confirmed_edge(u, v, now_ms),
                        graph.has_confirmed_edge(v, u, now_ms)
                    );
                }
            }

            // Check route planning for (PEERS[0] -> PEERS[4]) against differential BFS oracle & all 6 gates
            let src = PEERS[0];
            let dst = PEERS[4];
            let dm = BitchatPacket {
                version: 2,
                packet_type: MessageType::NoiseEncrypted.as_u8(),
                sender_id: src.to_vec(),
                recipient_id: Some(dst.to_vec()),
                timestamp: now_ms,
                payload: b"dm".to_vec(),
                signature: None,
                ttl: 6,
                route: None,
                is_rsr: false,
                wire_payload: None,
            };

            let direct_peers: Vec<PeerIdBytes> = PEERS
                .iter()
                .copied()
                .filter(|&p| graph.has_confirmed_edge(src, p, now_ms))
                .collect();

            let planned = graph.plan_source_route_for_packet(&dm, src, &direct_peers, now_ms);
            let oracle_exists = !graph.has_recent_route_failure(src, dst, now_ms)
                && oracle_shortest_path_exists(&graph, src, dst, 4, now_ms);

            prop_assert_eq!(planned.is_some(), oracle_exists);

            if let Some(route) = planned {
                // InvNoRoutingLoops & InvOriginationPolicyRespected
                prop_assert!(!route.is_empty() && route.len() <= 4);
                prop_assert!(!graph.has_confirmed_edge(src, dst, now_ms));
                prop_assert!(!graph.has_recent_route_failure(src, dst, now_ms));
                prop_assert!(graph.is_v2_capable(dst, now_ms));

                let mut seen_hops = HashSet::new();
                let mut prev = src;
                for &hop in &route {
                    prop_assert_ne!(hop, src);
                    prop_assert_ne!(hop, dst);
                    prop_assert!(seen_hops.insert(hop));
                    prop_assert!(graph.is_v2_capable(hop, now_ms));
                    prop_assert!(graph.has_confirmed_edge(prev, hop, now_ms));
                    prev = hop;
                }
                prop_assert!(graph.has_confirmed_edge(prev, dst, now_ms));

                // InvTtlBoundedAndMonotonic: RelayEngine at first hop must forward unicast,
                // decrement TTL strictly, and NEVER emit TTL == 0 (TTL == 1 must drop!)
                let mut routed_pkt = dm.clone();
                routed_pkt.route = Some(route.iter().map(|h| h.to_vec()).collect());
                let mut relay = RelayEngine::new(route[0]);
                match relay.evaluate_relay(&routed_pkt, 10, now_ms, 0.0) {
                    RelayDecision::ForwardUnicast { next_hop, packet, .. } => {
                        let expected_next = if route.len() > 1 { route[1] } else { dst };
                        prop_assert_eq!(next_hop, expected_next);
                        prop_assert_eq!(packet.ttl, routed_pkt.ttl - 1);
                        prop_assert!(packet.ttl >= 1);
                    }
                    other => prop_assert!(false, "expected ForwardUnicast, got {:?}", other),
                }
                let mut final_hop_pkt = routed_pkt.clone();
                final_hop_pkt.ttl = 1;
                final_hop_pkt.timestamp = now_ms + 1;
                prop_assert_eq!(
                    relay.evaluate_relay(&final_hop_pkt, 10, now_ms, 0.0),
                    RelayDecision::Drop(DropReason::TtlExpired)
                );
                // Gate 0: already-routed packet must never be re-routed
                prop_assert!(graph.plan_source_route_for_packet(&routed_pkt, src, &direct_peers, now_ms).is_none());
            }

            // Gate 0: Fragment packet must never originate a source route
            let mut frag_pkt = dm.clone();
            frag_pkt.packet_type = MessageType::Fragment.as_u8();
            prop_assert!(graph.plan_source_route_for_packet(&frag_pkt, src, &direct_peers, now_ms).is_none());

            // Gate 3: TTL <= 1 MUST NEVER originate a source route
            let mut low_ttl = dm;
            low_ttl.ttl = 1;
            prop_assert!(graph.plan_source_route_for_packet(&low_ttl, src, &direct_peers, now_ms).is_none());
        }
    }

    /// Refinement of `RequestSyncRSR.tla` + GCS diff completeness oracle.
    #[test]
    fn prop_request_sync_rsr_refines_tla_invariants(
        actions in prop::collection::vec(arb_rsr_action(), 1..50),
    ) {
        let mut tracker = RequestSyncTracker::new();
        // Independent oracle mirrors RequestSyncRSR.tla state
        let mut oracle_unicast: BTreeMap<PeerIdBytes, (u64, u64)> = BTreeMap::new();
        let mut oracle_bcast: Option<u64> = None;
        let mut now_ms = 1_000_000u64;

        for action in actions {
            match action {
                RsrAction::RegisterUnicast(idx) => {
                    tracker.register_unicast_request(PEERS[idx], now_ms);
                    oracle_unicast.insert(PEERS[idx], (now_ms, now_ms));
                }
                RsrAction::RegisterBroadcast => {
                    tracker.register_broadcast_request(now_ms);
                    oracle_bcast = Some(now_ms);
                }
                RsrAction::AdvanceMs(dt) => {
                    now_ms += dt;
                }
                RsrAction::ValidateRsr { responder_idx, packet_type, directed, is_rsr, ts_offset } => {
                    let responder = PEERS[responder_idx];
                    let pkt_ts = if ts_offset >= 0 {
                        now_ms.saturating_add(ts_offset as u64)
                    } else {
                        now_ms.saturating_sub(ts_offset.unsigned_abs())
                    };
                    let pkt = BitchatPacket {
                        version: 1,
                        packet_type,
                        sender_id: responder.to_vec(),
                        recipient_id: if directed {
                            Some(PEERS[4].to_vec())
                        } else {
                            Some(BROADCAST_RECIPIENT_ID.to_vec())
                        },
                        timestamp: pkt_ts,
                        payload: b"gossip".to_vec(),
                        signature: None,
                        ttl: 0,
                        route: None,
                        is_rsr,
                        wire_payload: None,
                    };

                    // Prune oracle identically to TLA+ Tick/prune
                    oracle_unicast.retain(|_, &mut (start, last)| {
                        now_ms.saturating_sub(last) <= RSR_ACTIVITY_WINDOW_MS
                            && now_ms.saturating_sub(start) <= RSR_MAX_RESPONSE_LIFETIME_MS
                    });
                    if let Some(bts) = oracle_bcast {
                        if now_ms.saturating_sub(bts) > RSR_BROADCAST_WINDOW_MS {
                            oracle_bcast = None;
                        }
                    }

                    let actual = tracker.validate_rsr(responder, &pkt, None, now_ms);

                    let expected = if directed || !is_gossip_syncable_type(packet_type) {
                        RsrValidation::DisallowedType
                    } else if !is_rsr {
                        RsrValidation::Unsolicited
                    } else if pkt_ts > now_ms.saturating_add(STANDARD_TIMESTAMP_SKEW_MS) {
                        RsrValidation::FutureDated
                    } else if let Some(entry) = oracle_unicast.get_mut(&responder) {
                        if now_ms > entry.1 {
                            entry.1 = now_ms;
                        }
                        RsrValidation::Accepted
                    } else if oracle_bcast.is_some() {
                        RsrValidation::Accepted
                    } else {
                        RsrValidation::Unsolicited
                    };

                    prop_assert_eq!(actual, expected);
                }
            }
        }
    }

    /// Differential test: GossipSyncEngine diff never misses any archived packet absent from peer.
    #[test]
    fn prop_gossip_sync_diff_never_misses_packets(
        payloads in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..32), 1..25),
        split_at in 0usize..25,
    ) {
        let now_ms = 1_700_000_000_000u64;
        let mut node_a = GossipSyncEngine::new(PEERS[0], SyncConfig::default());
        let mut node_b = GossipSyncEngine::new(PEERS[1], SyncConfig::default());
        let mut a_ids = HashSet::new();
        let mut b_ids = HashSet::new();

        for (i, payload) in payloads.into_iter().enumerate() {
            let pkt = BitchatPacket {
                version: 1,
                packet_type: MessageType::Message.as_u8(),
                sender_id: PEERS[0].to_vec(),
                recipient_id: None,
                timestamp: now_ms + i as u64,
                payload,
                signature: None,
                ttl: 5,
                route: None,
                is_rsr: false,
                wire_payload: None,
            };
            let id = compute_packet_id(&pkt);
            node_a.on_public_packet_seen(pkt.clone());
            a_ids.insert(id);
            if i < split_at {
                node_b.on_public_packet_seen(pkt);
                b_ids.insert(id);
            }
        }

        let req_pkt = node_b.build_sync_request(Some(PEERS[0]), None, None, now_ms + 1_000).unwrap();
        let req = RequestSyncPacket::decode(&req_pkt.payload).unwrap();
        let peer_filter = gcs_decode_to_sorted_set(req.p, req.m, &req.data);
        let served = node_a.handle_sync_request(PEERS[1], &req, now_ms + 1_010);
        let served_ids: HashSet<[u8; 16]> = served.iter().map(compute_packet_id).collect();

        // Every served packet must have is_rsr=true and ttl=0
        for p in &served {
            prop_assert!(p.is_rsr);
            prop_assert_eq!(p.ttl, 0);
        }
        // Zero false negatives in GCS => NO packet already held by B is redundantly re-served
        for known in &b_ids {
            prop_assert!(!served_ids.contains(known));
        }
        // Exact GCS diff completeness: A serves `id` iff `id` is absent from B's decoded GCS filter
        for id in &a_ids {
            let expected_served = !gcs_contains_id(&peer_filter, req.m, id);
            prop_assert_eq!(served_ids.contains(id), expected_served);
        }
    }

    /// Refinement of `MessageRouter.tla`: asserts InvMonotonicDeliveryState,
    /// InvNostrOkSuppressesCourierFallback, InvCourierDepositCap, and InvNoExpiredMessageRetained
    /// across arbitrary randomized transport/clock/receipt traces.
    #[test]
    fn prop_message_router_refines_tla_invariants(
        init_ble in any::<bool>(),
        init_nostr in any::<bool>(),
        actions in prop::collection::vec(arb_router_action(), 1..40),
    ) {
        let mut router = MessageRouter::new(
            DEFAULT_MESSAGE_TTL_MS,
            DEFAULT_FAILOVER_DELAY_MS,
            DEFAULT_MAX_SEND_ATTEMPTS,
        );
        let t0 = 1_000_000u64;
        let mut now = t0;

        let make_reach = |ble: bool, nostr: bool| {
            let mut v = Vec::new();
            if ble {
                v.push(PeerReachability {
                    transport: TransportKind::BleMesh,
                    connected: true,
                    reachable: true,
                    prompt: true,
                    secure: true,
                });
            }
            if nostr {
                v.push(PeerReachability {
                    transport: TransportKind::Nostr,
                    connected: false,
                    reachable: true,
                    prompt: true,
                    secure: true,
                });
            }
            v
        };

        router.update_peer_reachability("bob", make_reach(init_ble, init_nostr), now);
        let init_cmds = router.send_private("bob", "m1", "hello", now).unwrap();

        let mut peak_state = DeliveryState::Sending;
        let mut nostr_accepted = false;
        let mut bridge_accepted = false;
        let mut courier_deposits = 0usize;
        let mut send_attempts = 0u32;

        let check_cmds = |cmds: &[RouterCommand],
                          peak: &mut DeliveryState,
                          nostr_ok: bool,
                          bridge_ok: bool,
                          couriers: &mut usize,
                          attempts: &mut u32| -> Result<(), TestCaseError> {
            for cmd in cmds {
                match cmd {
                    RouterCommand::SendViaTransport { transport, .. } => {
                        // InvNostrOkSuppressesRepublish
                        prop_assert!(!nostr_ok || *transport != TransportKind::Nostr);
                        *attempts += 1;
                        prop_assert!(*attempts <= DEFAULT_MAX_SEND_ATTEMPTS);
                    }
                    RouterCommand::DepositToCourier { via_bridge, .. } => {
                        // InvNostrOkSuppressesCourierFallback
                        prop_assert!(!nostr_ok, "courier deposit after Nostr OK violated!");
                        if !via_bridge {
                            *couriers += 1;
                            prop_assert!(*couriers <= DEFAULT_MAX_COURIERS_PER_MESSAGE);
                        }
                    }
                    RouterCommand::UpdateStatus { state, .. } => {
                        // InvMonotonicDeliveryState
                        prop_assert!(*state >= *peak, "delivery state regressed from {:?} to {:?}", *peak, *state);
                        *peak = *state;
                    }
                    RouterCommand::DropMessage { reason, .. } => {
                        // InvAcceptedMessageNeverExpiresAsFailed
                        prop_assert!(!nostr_ok && !bridge_ok, "accepted message dropped: {:?}", reason);
                    }
                }
            }
            Ok(())
        };

        check_cmds(&init_cmds, &mut peak_state, nostr_accepted, bridge_accepted, &mut courier_deposits, &mut send_attempts)?;

        for action in actions {
            let cmds = match action {
                RouterAction::SetReachability { ble, nostr, nostr_allowed, bridge } => {
                    router.set_nostr_allowed(nostr_allowed);
                    router.set_bridge_courier_enabled(bridge);
                    router.update_peer_reachability("bob", make_reach(ble, nostr), now)
                }
                RouterAction::OnTransportSent(kind) => match kind {
                    0 => router.on_transport_sent("bob", "m1", TransportKind::BleMesh, None),
                    1 => {
                        if router.pending_count() > 0 {
                            nostr_accepted = true;
                        }
                        router.on_transport_sent("bob", "m1", TransportKind::Nostr, Some("npub1bob"))
                    }
                    2 => router.on_transport_sent("bob", "m1", TransportKind::Courier, None),
                    _ => {
                        if router.pending_count() > 0 {
                            bridge_accepted = true;
                        }
                        router.on_transport_sent("bob", "m1", TransportKind::BridgeCourier, None)
                    }
                },
                RouterAction::OnTransportFailed(kind) => {
                    let transport = [
                        TransportKind::BleMesh,
                        TransportKind::Nostr,
                        TransportKind::Courier,
                        TransportKind::BridgeCourier,
                    ][kind as usize];
                    if transport == TransportKind::Courier && router.pending_count() > 0 {
                        // A failed deposit gives its slot back.
                        courier_deposits = courier_deposits.saturating_sub(1);
                    }
                    router.on_transport_failed("bob", "m1", transport, now)
                }
                RouterAction::OnReceipt(is_read) => router.on_receipt("bob", "m1", is_read),
                RouterAction::Tick(dt) => {
                    now = now.saturating_add(dt);
                    let c = router.tick(now);
                    // InvNoExpiredMessageRetained
                    if now.saturating_sub(t0) > DEFAULT_MESSAGE_TTL_MS {
                        prop_assert_eq!(router.pending_count(), 0);
                    }
                    c
                }
            };
            check_cmds(&cmds, &mut peak_state, nostr_accepted, bridge_accepted, &mut courier_deposits, &mut send_attempts)?;
        }
    }

    /// RelayEngine loop-rejection invariant: any duplicate hop in a v2 route MUST drop with RouteLoopDetected.
    #[test]
    fn prop_relay_engine_rejects_any_duplicate_hop_loop(
        hop_a in 1usize..5,
        hop_b in 1usize..5,
    ) {
        let mut relay = RelayEngine::new(PEERS[hop_a]);
        let pkt = BitchatPacket {
            version: 2,
            packet_type: MessageType::NoiseEncrypted.as_u8(),
            sender_id: PEERS[0].to_vec(),
            recipient_id: Some(PEERS[4].to_vec()),
            timestamp: 1_000_000,
            payload: b"loop".to_vec(),
            signature: None,
            ttl: 6,
            route: Some(vec![
                PEERS[hop_a].to_vec(),
                PEERS[hop_b].to_vec(),
                PEERS[hop_a].to_vec(),
            ]),
            is_rsr: false,
            wire_payload: None,
        };
        if PEERS[hop_a] != PEERS[4] && PEERS[hop_a] != PEERS[0] {
            prop_assert_eq!(
                relay.evaluate_relay(&pkt, 10, 1_000_000, 0.0),
                RelayDecision::Drop(DropReason::RouteLoopDetected)
            );
        }
    }
}
