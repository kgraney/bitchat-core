//! A clock that is set back, or a flood from a stranger, must not stop ordinary traffic.

use bitchat_protocol as p;
use bitchat_wire as w;

const T: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;

#[test]
fn noise_message_limiter_after_clock_goes_back() {
    let mut l = p::NoiseRateLimiter::default();
    assert!(l.allow_message("peer", T + DAY)); // clock was one day fast
    let mut refused_at = None;
    for i in 0..500u64 {
        if !l.allow_message("peer", T + i * 10_000) {
            refused_at = Some(i);
            break;
        }
    }
    let other =
        (0..5000u64).position(|i| !l.allow_message(&format!("p{i}"), T + 6_000_000 + i * 10_000));
    assert_eq!(
        (refused_at, other),
        (None, None),
        "one message per 10 s must never be limited"
    );
}

#[test]
fn noise_handshake_limiter_after_clock_goes_back() {
    let mut l = p::NoiseRateLimiter::default();
    assert!(l.allow_handshake("peer", T + DAY));
    let refused = (0..50u64).position(|i| !l.allow_handshake("peer", T + i * 600_000));
    assert_eq!(
        refused, None,
        "one handshake per 10 min must never be limited"
    );
}

#[test]
fn rate_tracker_after_clock_goes_back() {
    let mut r = p::BoundedRateTracker::new(10, 60_000, 100);
    assert!(r.allow("depositor", T + DAY));
    let refused = (0..200u64).position(|i| !r.allow("depositor", T + i * 60_001));
    assert_eq!(refused, None, "one event a minute must never hit 10/min");
}

#[test]
fn downlinks_after_clock_goes_back() {
    let mut c = p::CarrierRelayState::new(p::CarrierRelayConfig::bridge_default());
    c.record_downlink_emitted("old".into(), T + DAY);
    let mut stuck = None;
    for i in 0..200u64 {
        let now = T + i * 60_001;
        c.enqueue_downlink(p::PendingDownlinkItem {
            scope: "u4pru".into(),
            event_id: format!("e{i}"),
            created_at_secs: (now / 1000) as i64,
            event_json: "{}".into(),
            allow_published_event: false,
            live_location_token: None,
            radio_message_id_hint: None,
        });
        match c.pop_next_downlink(now) {
            Some(d) => c.record_downlink_emitted(d.event_id, now),
            None => {
                stuck = Some(i);
                break;
            }
        }
    }
    assert_eq!(stuck, None, "one downlink a minute must always be allowed");
}

#[test]
fn registry_after_clock_goes_back() {
    let mut r = p::MeshPeerRegistry::new(180_000);
    r.add_or_update_legacy_peer("0102030405060708", "bob".into(), T + DAY, 0);
    assert!(r.cleanup_stale_peers(T, 1_000).is_empty());
    let gone = r.cleanup_stale_peers(T + 180_001, 181_001);
    assert_eq!(
        gone.len(),
        1,
        "a peer silent for the timeout must be removed"
    );
}

fn pkt(ty: w::MessageType, sender: [u8; 8], ts: u64, payload: Vec<u8>) -> w::BitchatPacket {
    w::BitchatPacket {
        version: 1,
        packet_type: ty.as_u8(),
        sender_id: sender.to_vec(),
        recipient_id: None,
        timestamp: ts,
        payload,
        signature: Some(vec![7; 64]),
        ttl: 7,
        route: None,
        is_rsr: false,
        wire_payload: None,
    }
}

#[test]
fn announce_flood_does_not_make_neighbours_resend_everything() {
    let mut a = p::GossipSyncEngine::new([9; 8], p::SyncConfig::default());
    let mut b = p::GossipSyncEngine::new([8; 8], p::SyncConfig::default());
    for i in 0..100u64 {
        let m = pkt(
            w::MessageType::Message,
            [5; 8],
            T - 600_000 - i * 1000,
            format!("msg {i}").into_bytes(),
        );
        a.on_public_packet_seen_at(m.clone(), T, 0, Some(500));
        b.on_public_packet_seen_at(m, T, 0, Some(500));
    }
    for i in 0..400u64 {
        let s = (i + 1_000_000).to_be_bytes();
        let m = pkt(w::MessageType::Announce, s, T - 1000, vec![1, 2, 3]);
        a.on_public_packet_seen_at(m.clone(), T, 0, Some(500));
        b.on_public_packet_seen_at(m, T, 0, Some(500));
    }
    let types = w::SyncTypeFlags::PUBLIC_MESSAGES;
    let snap = a
        .build_gcs_request_payload(types, 500, 400, 0.01, T)
        .unwrap();
    let req = w::RequestSyncPacket::decode(&snap.encoded_payload).unwrap();
    let plan = b.plan_sync_response([9; 8], &req, T, false, 0);
    let msgs = plan
        .packets
        .iter()
        .filter(|x| x.packet_type == w::MessageType::Message.as_u8())
        .count();
    assert_eq!(
        msgs, 0,
        "both sides hold the same 100 messages; nothing should be resent"
    );
}

#[test]
fn two_mesh_links_do_not_use_up_the_attempts() {
    let mut r = p::MessageRouter::default();
    let up = |t| p::PeerReachability {
        transport: t,
        connected: true,
        reachable: true,
        prompt: true,
        secure: true,
    };
    r.update_peer_reachability(
        "bob",
        vec![
            up(p::TransportKind::BleMesh),
            up(p::TransportKind::WifiAware),
        ],
        T,
    );
    let mut sends = r.send_private("bob", "m1", "hi", T).unwrap().len();
    let mut dropped_after = None;
    for s in 1..=60u64 {
        for c in r.tick(T + s * 1000) {
            match c {
                p::RouterCommand::SendViaTransport { .. } => sends += 1,
                p::RouterCommand::DropMessage { .. } => dropped_after = Some(s),
                _ => {}
            }
        }
    }
    let late = r.on_receipt("bob", "m1", false).len();
    assert_eq!(
        (dropped_after, late),
        (None, 1),
        "sends={sends}: 24 h TTL message dropped in seconds, late receipt ignored"
    );
}

#[test]
fn link_revalidation_after_clock_goes_back() {
    let mut l = p::LinkAuthState::default();
    assert!(l
        .reserve_revalidation("link", "peer", true, None, T + DAY)
        .is_some());
    assert!(
        l.reserve_revalidation("link", "peer", true, None, T + 12 * 3_600_000)
            .is_some(),
        "still cooling down"
    );
}

#[test]
fn identical_stores_resend_nothing() {
    let mut a = p::GossipSyncEngine::new([9; 8], p::SyncConfig::default());
    let mut b = p::GossipSyncEngine::new([8; 8], p::SyncConfig::default());
    for i in 0..100u64 {
        let m = pkt(
            w::MessageType::Message,
            [5; 8],
            T - 600_000 - i * 1000,
            format!("msg {i}").into_bytes(),
        );
        a.on_public_packet_seen_at(m.clone(), T, 0, Some(500));
        b.on_public_packet_seen_at(m, T, 0, Some(500));
    }
    let snap = a
        .build_gcs_request_payload(w::SyncTypeFlags::PUBLIC_MESSAGES, 500, 400, 0.01, T)
        .unwrap();
    let req = w::RequestSyncPacket::decode(&snap.encoded_payload).unwrap();
    assert_eq!(
        b.plan_sync_response([9; 8], &req, T, false, 0)
            .packets
            .len(),
        0
    );
}

#[test]
fn clock_set_back_does_not_lift_the_noise_limit() {
    let mut l = p::NoiseRateLimiter::default();
    for _ in 0..p::NoiseRateLimitConfig::default().max_peer_messages {
        assert!(l.allow_message("peer", T + DAY));
    }
    assert!(!l.allow_message("peer", T));
}

#[test]
fn announce_flood_still_lets_missing_messages_through() {
    let mut a = p::GossipSyncEngine::new([9; 8], p::SyncConfig::default());
    let mut b = p::GossipSyncEngine::new([8; 8], p::SyncConfig::default());
    for i in 0..20u64 {
        let m = pkt(
            w::MessageType::Message,
            [5; 8],
            T - 600_000 - i * 1000,
            format!("msg {i}").into_bytes(),
        );
        if i != 3 {
            a.on_public_packet_seen_at(m.clone(), T, 0, Some(500));
        }
        b.on_public_packet_seen_at(m, T, 0, Some(500));
    }
    for i in 0..400u64 {
        let s = (i + 1_000_000).to_be_bytes();
        let m = pkt(w::MessageType::Announce, s, T - 1000, vec![1, 2, 3]);
        a.on_public_packet_seen_at(m, T, 0, Some(500));
    }
    let snap = a
        .build_gcs_request_payload(w::SyncTypeFlags::PUBLIC_MESSAGES, 500, 400, 0.01, T)
        .unwrap();
    let req = w::RequestSyncPacket::decode(&snap.encoded_payload).unwrap();
    let plan = b.plan_sync_response([9; 8], &req, T, false, 0);
    assert!(plan.packets.iter().any(|x| x.payload == b"msg 3"));
}

#[test]
fn failover_tries_the_other_link_once_then_waits() {
    let mut r = p::MessageRouter::default();
    let up = |t| p::PeerReachability {
        transport: t,
        connected: true,
        reachable: true,
        prompt: true,
        secure: true,
    };
    r.update_peer_reachability(
        "bob",
        vec![
            up(p::TransportKind::BleMesh),
            up(p::TransportKind::WifiAware),
        ],
        T,
    );
    r.send_private("bob", "m1", "hi", T).unwrap();
    let sent: Vec<_> = (1..=60u64)
        .flat_map(|s| r.tick(T + s * 1000))
        .filter_map(|c| match c {
            p::RouterCommand::SendViaTransport { transport, .. } => Some(transport),
            _ => None,
        })
        .collect();
    assert_eq!(sent, [p::TransportKind::WifiAware]);
}

#[test]
fn late_receipt_counts_after_the_message_expired() {
    let mut r = p::MessageRouter::default();
    r.send_private("bob", "m1", "hi", T).unwrap();
    let dropped = r.tick(T + p::DEFAULT_MESSAGE_TTL_MS + 1);
    assert!(matches!(
        dropped[..],
        [p::RouterCommand::DropMessage { .. }]
    ));
    assert_eq!(r.on_receipt("bob", "m1", false).len(), 1);
    assert_eq!(r.on_receipt("bob", "m1", false).len(), 0);
}
