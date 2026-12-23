//! Kani bounded model-checking proof harnesses for `bitchat-protocol`.
//!
//! Run locally with: `cargo kani -p bitchat-protocol`

use bitchat_wire::{BitchatPacket, MessageType, BROADCAST_RECIPIENT_ID};

use crate::graph::MeshTopologyGraph;
use crate::relay::{
    adaptive_relay_probability, compute_relay_ttl, is_addressed_to_peer,
    is_timestamp_within_standard_skew, FRAGMENT_RELAY_TTL_CAP_DENSE, HIGH_DEGREE_THRESHOLD,
    MAX_RELAY_TTL, STANDARD_TIMESTAMP_SKEW_MS,
};
use crate::router::{
    select_receipt_transport, transport_can_carry_content, PeerReachability, TransportKind,
};
use crate::sync_engine::is_gossip_syncable_type;

/// Exhaustive proof over ALL `(pkt_ts, now_ms) ∈ u64^2`:
/// matches exact arbitrary-precision `|pkt_ts - now_ms| <= 120_000` with zero overflow.
#[kani::proof]
fn proof_standard_timestamp_skew_exact_spec() {
    let pkt_ts: u64 = kani::any();
    let now_ms: u64 = kani::any();

    let actual = is_timestamp_within_standard_skew(pkt_ts, now_ms);
    let diff = (pkt_ts as i128 - now_ms as i128).unsigned_abs();
    let expected = diff <= (STANDARD_TIMESTAMP_SKEW_MS as u128);
    assert_eq!(actual, expected);
}

#[kani::proof]
fn proof_compute_relay_ttl_never_emits_zero_and_respects_caps() {
    let raw_type: u8 = kani::any();
    let incoming_ttl: u8 = kani::any();
    let directed: bool = kani::any();
    let network_size: usize = kani::any();

    let Some(msg_type) = MessageType::from_u8(raw_type) else {
        return;
    };

    let result = compute_relay_ttl(msg_type, incoming_ttl, directed, network_size);

    // Link-local types and TTL <= 1 MUST NEVER be relayed
    if matches!(msg_type, MessageType::RequestSync | MessageType::AnnounceV2) || incoming_ttl <= 1
    {
        assert!(result.is_none());
        return;
    }

    // All other valid types with TTL >= 2 MUST relay deterministically with 1 <= next_ttl <= 6
    let next_ttl = result.expect("non-link-local packet with TTL >= 2 must relay deterministically");
    assert!(next_ttl >= 1);
    assert!(next_ttl <= MAX_RELAY_TTL - 1);
    assert!(next_ttl < incoming_ttl);

    let ttl_cap = incoming_ttl.min(MAX_RELAY_TTL);
    let is_critical_or_directed = msg_type == MessageType::NoiseHandshake
        || (directed
            && matches!(
                msg_type,
                MessageType::Fragment
                    | MessageType::NoiseEncrypted
                    | MessageType::CourierEnvelope
                    | MessageType::Ping
                    | MessageType::Pong
                    | MessageType::NostrCarrier
            ));

    if is_critical_or_directed {
        // Session-critical & directed packets are never dense-clamped
        assert_eq!(next_ttl, ttl_cap - 1);
    } else if matches!(msg_type, MessageType::Fragment | MessageType::VoiceFrame) {
        if network_size >= HIGH_DEGREE_THRESHOLD {
            assert!(next_ttl <= FRAGMENT_RELAY_TTL_CAP_DENSE - 1);
        } else {
            assert_eq!(next_ttl, ttl_cap - 1);
        }
    } else if network_size >= HIGH_DEGREE_THRESHOLD {
        assert!(next_ttl <= 4);
    } else if network_size <= 2 {
        assert_eq!(next_ttl, ttl_cap - 1);
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn proof_source_route_packet_gates_exact() {
    let local: [u8; 8] = kani::any();
    let sender: [u8; 8] = kani::any();
    let dst: [u8; 8] = kani::any();
    let direct_peer: [u8; 8] = kani::any();
    let packet_type: u8 = kani::any();
    let ttl: u8 = kani::any();
    let has_route: bool = kani::any();

    let pkt = BitchatPacket {
        version: 2,
        packet_type,
        sender_id: sender.to_vec(),
        recipient_id: Some(dst.to_vec()),
        timestamp: 0,
        payload: Vec::new(),
        signature: None,
        ttl,
        route: if has_route { Some(Vec::new()) } else { None },
        is_rsr: false,
        wire_payload: None,
    };

    let result = MeshTopologyGraph::check_source_route_packet_gates(&pkt, local, &[direct_peer]);
    let expected = (!has_route
        && packet_type != MessageType::Fragment.as_u8()
        && sender == local
        && dst != BROADCAST_RECIPIENT_ID
        && dst != local
        && ttl > 1
        && dst != direct_peer)
        .then_some(dst);
    assert_eq!(result, expected);
}

#[kani::proof]
fn proof_adaptive_relay_probability_bounds() {
    let ttl: u8 = kani::any();
    let net_size: usize = kani::any();

    let p = adaptive_relay_probability(ttl, net_size);
    assert!(p >= 0.40 && p <= 1.0);
    if ttl >= 4 || net_size <= 10 {
        assert_eq!(p, 1.0);
    }
}

/// Exhaustive proof over ALL 256 possible packet type bytes (`0x00..=0xFF`) per
/// `REQUEST_SYNC_MANAGER.md` RSR allowlist rules.
#[kani::proof]
fn proof_gossip_syncable_type_allowlist_exact() {
    let raw: u8 = kani::any();
    let allowed = is_gossip_syncable_type(raw);

    let expected = matches!(
        raw,
        0x01 // Announce
        | 0x02 // Message
        | 0x22 // FileTransfer
        | 0x23 // BoardPost
        | 0x24 // PrekeyBundle
        | 0x25 // GroupMessage
    );
    assert_eq!(allowed, expected);

    // Explicitly prove security-sensitive / link-local types are NEVER sync-allowlisted.
    assert!(!is_gossip_syncable_type(MessageType::Leave.as_u8()));
    assert!(!is_gossip_syncable_type(
        MessageType::NoiseHandshake.as_u8()
    ));
    assert!(!is_gossip_syncable_type(
        MessageType::NoiseEncrypted.as_u8()
    ));
    assert!(!is_gossip_syncable_type(MessageType::Fragment.as_u8()));
    assert!(!is_gossip_syncable_type(MessageType::RequestSync.as_u8()));
    assert!(!is_gossip_syncable_type(MessageType::AnnounceV2.as_u8()));
    assert!(!is_gossip_syncable_type(MessageType::VoiceFrame.as_u8()));
}

#[kani::proof]
fn proof_is_addressed_to_peer_never_matches_broadcast() {
    let local: [u8; 8] = kani::any();
    let pkt = BitchatPacket {
        version: 2,
        packet_type: MessageType::Message.as_u8(),
        sender_id: [0u8; 8].to_vec(),
        recipient_id: Some(BROADCAST_RECIPIENT_ID.to_vec()),
        timestamp: 0,
        payload: Vec::new(),
        signature: None,
        ttl: 5,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    assert!(!is_addressed_to_peer(&pkt, local));
}

#[kani::proof]
fn proof_select_receipt_transport_respects_nostr_policy() {
    let transports = [
        TransportKind::BleMesh,
        TransportKind::WifiAware,
        TransportKind::Nostr,
        TransportKind::Courier,
        TransportKind::BridgeCourier,
    ];
    let i0: usize = kani::any();
    let i1: usize = kani::any();
    kani::assume(i0 < transports.len() && i1 < transports.len());

    let r0 = PeerReachability {
        transport: transports[i0],
        connected: kani::any(),
        reachable: kani::any(),
        prompt: kani::any(),
        secure: kani::any(),
    };
    let r1 = PeerReachability {
        transport: transports[i1],
        connected: kani::any(),
        reachable: kani::any(),
        prompt: kani::any(),
        secure: kani::any(),
    };

    // When nostr_allowed == false, Nostr MUST NEVER be selected.
    let selected = select_receipt_transport(&[r0, r1], false);
    assert_ne!(selected, Some(TransportKind::Nostr));
}

#[kani::proof]
fn proof_transport_content_length_bounds() {
    // Verify boundary values for BLE/mesh (255B) vs Nostr extended (16,000B)
    let len_255 = "a".repeat(255);
    let len_256 = "a".repeat(256);

    assert!(transport_can_carry_content(
        TransportKind::BleMesh,
        &len_255
    ));
    assert!(!transport_can_carry_content(
        TransportKind::BleMesh,
        &len_256
    ));
    assert!(transport_can_carry_content(
        TransportKind::Courier,
        &len_255
    ));
    assert!(!transport_can_carry_content(
        TransportKind::Courier,
        &len_256
    ));
    assert!(transport_can_carry_content(TransportKind::Nostr, &len_256));
}
