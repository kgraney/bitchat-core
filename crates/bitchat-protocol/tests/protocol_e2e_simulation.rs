//! Standalone multi-node protocol E2E simulation (Alice <-> Bob <-> Charlie <-> Dave)
//! combining `bitchat-wire`, `bitchat-crypto`, and `bitchat-protocol` with zero app dependencies.

use bitchat_crypto::{
    sign_packet, verify_announcement_binding, verify_packet_signature, Ed25519Keypair,
    X25519Keypair,
};
use bitchat_protocol::{
    DropReason, GossipSyncEngine, MeshTopologyGraph, PeerIdBytes, RelayDecision, RelayEngine,
    RsrValidation, SyncConfig,
};
use bitchat_wire::{
    compute_packet_id, decode, encode, short_peer_id_bytes, split_frame_into_fragments,
    AnnouncementPacket, BitchatPacket, ChatMessagePayload, FragmentPayload, MessageType,
    PeerCapabilities, RequestSyncPacket, SyncTypeFlags,
};

struct MeshNode {
    name: String,
    noise: X25519Keypair,
    signing: Ed25519Keypair,
    peer_id: PeerIdBytes,
    graph: MeshTopologyGraph,
    relay: RelayEngine,
    sync: GossipSyncEngine,
}

impl MeshNode {
    fn new(name: &str) -> Self {
        // Fixed keys: the sync filter has a 1% false-positive rate, so random IDs fail some runs.
        let mut key = [0x42; 32];
        key[..name.len()].copy_from_slice(name.as_bytes());
        let noise = X25519Keypair::from_private_key(&key).unwrap();
        let signing = Ed25519Keypair::from_seed(&key).unwrap();
        let peer_id = short_peer_id_bytes(noise.public_key_bytes());
        Self {
            name: name.to_string(),
            noise,
            signing,
            peer_id,
            graph: MeshTopologyGraph::default(),
            relay: RelayEngine::new(peer_id),
            sync: GossipSyncEngine::new(peer_id, SyncConfig::default()),
        }
    }

    fn build_signed_announce(&self, neighbors: &[PeerIdBytes], now_ms: u64) -> BitchatPacket {
        let ann = AnnouncementPacket {
            nickname: self.name.clone(),
            noise_public_key: self.noise.public_key_bytes().to_vec(),
            signing_public_key: self.signing.public_key_bytes().to_vec(),
            direct_neighbors: Some(neighbors.iter().map(|n| n.to_vec()).collect()),
            capabilities: Some(PeerCapabilities::PRIVATE_MEDIA),
            bridge_geohash: None,
            unknown_tlvs: Vec::new(),
        };
        sign_packet(
            BitchatPacket {
                version: 1,
                packet_type: MessageType::Announce.as_u8(),
                sender_id: self.peer_id.to_vec(),
                recipient_id: None,
                timestamp: now_ms,
                payload: ann.encode().unwrap(),
                signature: None,
                ttl: 7,
                route: None,
                is_rsr: false,
                wire_payload: None,
            },
            self.signing.seed_bytes(),
        )
        .unwrap()
    }

    fn ingest_announce(&mut self, pkt: &BitchatPacket, now_ms: u64) {
        let ann = AnnouncementPacket::decode(&pkt.payload).unwrap();
        assert!(verify_announcement_binding(pkt, &ann));
        let origin: PeerIdBytes = pkt.sender_id.as_slice().try_into().unwrap();
        let neighbors: Option<Vec<PeerIdBytes>> = ann.direct_neighbors.as_ref().map(|v| {
            v.iter()
                .filter_map(|h| PeerIdBytes::try_from(h.as_slice()).ok())
                .collect()
        });
        self.graph.update_from_announcement(
            origin,
            Some(&ann.nickname),
            neighbors.as_deref(),
            ann.capabilities.is_some(),
            pkt.timestamp,
            now_ms,
        );
        self.sync.on_public_packet_seen(pkt.clone());
    }
}

#[test]
fn e2e_four_node_source_routed_delivery_and_failure_fallback() {
    let mut alice = MeshNode::new("alice");
    let mut bob = MeshNode::new("bob");
    let mut charlie = MeshNode::new("charlie");
    let mut dave = MeshNode::new("dave");

    let t0 = 1_764_460_800_000u64;

    // Linear topology: Alice <-> Bob <-> Charlie <-> Dave
    let announces = [
        alice.build_signed_announce(&[bob.peer_id], t0),
        bob.build_signed_announce(&[alice.peer_id, charlie.peer_id], t0),
        charlie.build_signed_announce(&[bob.peer_id, dave.peer_id], t0),
        dave.build_signed_announce(&[charlie.peer_id], t0),
    ];

    for pkt in &announces {
        let wire = encode(pkt, true).unwrap();
        let rx = decode(&wire).unwrap();
        alice.ingest_announce(&rx, t0);
        bob.ingest_announce(&rx, t0);
        charlie.ingest_announce(&rx, t0);
        dave.ingest_announce(&rx, t0);
    }

    // 1. Alice originates a directed message to Dave -> plans source route [Bob, Charlie]
    let draft = BitchatPacket {
        version: 1,
        packet_type: MessageType::NoiseEncrypted.as_u8(),
        sender_id: alice.peer_id.to_vec(),
        recipient_id: Some(dave.peer_id.to_vec()),
        timestamp: t0 + 100,
        payload: b"secret routed payload".to_vec(),
        signature: None,
        ttl: 7,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };

    let hops = alice
        .graph
        .plan_source_route_for_packet(&draft, alice.peer_id, &[bob.peer_id], t0 + 100)
        .expect("must find v2 confirmed source route [Bob, Charlie]");
    assert_eq!(hops, vec![bob.peer_id, charlie.peer_id]);

    let routed_signed = sign_packet(
        BitchatPacket {
            version: 2,
            route: Some(hops.iter().map(|h| h.to_vec()).collect()),
            ..draft.clone()
        },
        alice.signing.seed_bytes(),
    )
    .unwrap();
    let hop0_wire = encode(&routed_signed, true).unwrap();

    // 2. Bob receives hop0_wire -> forwards unicast to Charlie with TTL 6
    let bob_rx = decode(&hop0_wire).unwrap();
    let hop1_pkt = match bob.relay.evaluate_relay(&bob_rx, 4, t0 + 110, 0.0) {
        RelayDecision::ForwardUnicast {
            next_hop,
            packet,
            fallback_flood,
        } => {
            assert_eq!(next_hop, charlie.peer_id);
            assert!(fallback_flood);
            assert_eq!(packet.ttl, 6);
            packet
        }
        other => panic!("Bob expected ForwardUnicast to Charlie, got {other:?}"),
    };
    let hop1_wire = encode(&hop1_pkt, true).unwrap();

    // 3. Charlie receives hop1_wire -> last intermediate hop, forwards unicast to Dave with TTL 5
    let charlie_rx = decode(&hop1_wire).unwrap();
    let hop2_pkt = match charlie.relay.evaluate_relay(&charlie_rx, 4, t0 + 120, 0.0) {
        RelayDecision::ForwardUnicast {
            next_hop, packet, ..
        } => {
            assert_eq!(next_hop, dave.peer_id);
            assert_eq!(packet.ttl, 5);
            packet
        }
        other => panic!("Charlie expected ForwardUnicast to Dave, got {other:?}"),
    };
    let hop2_wire = encode(&hop2_pkt, true).unwrap();

    // 4. Dave receives hop2_wire -> consumes locally (Drop::AddressedToSelf) and verifies Alice's Ed25519 signature!
    let dave_rx = decode(&hop2_wire).unwrap();
    assert_eq!(
        dave.relay.evaluate_relay(&dave_rx, 4, t0 + 130, 0.0),
        RelayDecision::Drop(DropReason::AddressedToSelf)
    );
    assert!(verify_packet_signature(
        &dave_rx,
        alice.signing.public_key_bytes()
    ));
    assert_eq!(dave_rx.payload, b"secret routed payload");

    // 5. Route failure cooldown causes Alice to fall back to flooding until cooldown expires
    alice
        .graph
        .record_route_failure(alice.peer_id, dave.peer_id, t0 + 200);
    assert_eq!(
        alice
            .graph
            .plan_source_route_for_packet(&draft, alice.peer_id, &[bob.peer_id], t0 + 500),
        None
    );
}

#[test]
fn e2e_gossip_sync_and_targeted_fragment_resync_between_two_nodes() {
    let mut node_a = MeshNode::new("node-a");
    let mut node_b = MeshNode::new("node-b");
    let t0 = 1_764_461_000_000u64;

    // Both nodes know node_a's announce; node_a also has 20 public messages + 3 broadcast fragments.
    let ann_a = node_a.build_signed_announce(&[node_b.peer_id], t0);
    node_a.sync.on_public_packet_seen(ann_a.clone());

    let mut all_msgs = Vec::new();
    for i in 0u64..20 {
        let chat = ChatMessagePayload {
            id: format!("gossip-{i}"),
            sender: "node-a".into(),
            content: format!("public message #{i}"),
            timestamp_millis: t0 + i * 1_000,
            is_relay: false,
            is_private: false,
            original_sender: None,
            recipient_nickname: None,
            sender_peer_id: None,
            mentions: None,
            channel: None,
            is_encrypted: false,
            encrypted_content: None,
        };
        let pkt = BitchatPacket {
            version: 1,
            packet_type: MessageType::Message.as_u8(),
            sender_id: node_a.peer_id.to_vec(),
            recipient_id: None,
            timestamp: chat.timestamp_millis,
            payload: chat.encode(),
            signature: None,
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };
        node_a.sync.on_public_packet_seen(pkt.clone());
        if i < 12 {
            node_b.sync.on_public_packet_seen(pkt.clone());
        }
        all_msgs.push(pkt);
    }

    // Add a 3-fragment broadcast FileTransfer to node_a; node_b only received fragment 0.
    let stream_id = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
    let frags = split_frame_into_fragments(
        &vec![0x42u8; 600],
        MessageType::FileTransfer.as_u8(),
        stream_id,
        200,
    )
    .unwrap();
    assert_eq!(frags.len(), 3);
    for (idx, f) in frags.iter().enumerate() {
        let fpkt = BitchatPacket {
            version: 1,
            packet_type: MessageType::Fragment.as_u8(),
            sender_id: node_a.peer_id.to_vec(),
            recipient_id: None,
            timestamp: t0 + 30_000 + (idx as u64) * 10,
            payload: f.encode().unwrap(),
            signature: None,
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };
        node_a.sync.on_public_packet_seen(fpkt.clone());
        if idx == 0 {
            node_b.sync.on_public_packet_seen(fpkt);
        }
    }

    // 1. Node B requests general sync (Announce + Message) from Node A
    let req_pkt = node_b
        .sync
        .build_sync_request(
            Some(node_a.peer_id),
            Some(SyncTypeFlags::ANNOUNCE.union(SyncTypeFlags::MESSAGE)),
            None,
            t0 + 40_000,
        )
        .unwrap();
    assert_eq!(req_pkt.ttl, 0);

    let rx_req = RequestSyncPacket::decode(&req_pkt.payload).unwrap();
    let served = node_a
        .sync
        .handle_sync_request(node_b.peer_id, &rx_req, t0 + 40_100);

    // Must serve node_a's missing announce first, followed by missing messages 12..20
    assert_eq!(served[0].packet_type, MessageType::Announce.as_u8());
    let mut synced_msg_ids = Vec::new();
    for pkt in served {
        assert!(pkt.is_rsr);
        assert_eq!(pkt.ttl, 0);
        assert_eq!(
            node_b
                .sync
                .tracker_mut()
                .validate_rsr(node_a.peer_id, &pkt, None, t0 + 40_200),
            RsrValidation::Accepted
        );
        if pkt.packet_type == MessageType::Message.as_u8() {
            synced_msg_ids.push(compute_packet_id(&pkt));
        }
        node_b.sync.on_public_packet_seen(pkt);
    }
    assert!(
        synced_msg_ids.len() >= 7,
        "expected almost all 8 missing messages synced, got {}",
        synced_msg_ids.len()
    );

    // 2. Node B sends a targeted fragment_id_filter REQUEST_SYNC for the stalled stream
    let frag_req_pkt = node_b
        .sync
        .build_sync_request(
            Some(node_a.peer_id),
            Some(SyncTypeFlags::FRAGMENT),
            Some(&[stream_id]),
            t0 + 45_000,
        )
        .unwrap();
    let rx_frag_req = RequestSyncPacket::decode(&frag_req_pkt.payload).unwrap();
    let served_frags = node_a
        .sync
        .handle_sync_request(node_b.peer_id, &rx_frag_req, t0 + 45_100);

    // Must return ONLY the 2 missing fragments (indices 1 and 2) of `stream_id`
    assert_eq!(served_frags.len(), 2);
    let mut got_indices = Vec::new();
    for pkt in served_frags {
        let frag = FragmentPayload::decode(&pkt.payload).unwrap();
        assert_eq!(frag.fragment_id, stream_id);
        assert_eq!(
            node_b.sync.tracker_mut().validate_rsr(
                node_a.peer_id,
                &pkt,
                Some(frag.original_type),
                t0 + 45_200
            ),
            RsrValidation::Accepted
        );
        got_indices.push(frag.index);
    }
    got_indices.sort_unstable();
    assert_eq!(got_indices, vec![1, 2]);
}
