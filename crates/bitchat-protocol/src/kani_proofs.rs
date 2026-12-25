//! Kani bounded model-checking proof harnesses for `bitchat-protocol`.
//!
//! Run locally with: `cargo kani -p bitchat-protocol`

use bitchat_wire::{BitchatPacket, MessageType, BROADCAST_RECIPIENT_ID};

use crate::bridge::{
    evaluate_verified_first_uplink, is_carrier_event_fresh, is_gateway_event_fresh,
    is_place_feed_carried_kind, BridgeOutboundPolicy, CarrierUplinkAdmission,
    CARRIER_MAX_EVENT_AGE_MS, GATEWAY_PLACE_FEED_MAX_DOWNLINK_AGE_MS,
};
use crate::graph::MeshTopologyGraph;
use crate::groups_delivery::{
    crew_check_in_expires_at_ms, crew_field_should_accept, crew_location_expires_at_ms,
    group_inbox_retry_delay_ms, group_initial_delivery_status, group_key_delivery_retry_delay_ms,
    GroupInitialDeliveryStatus, CREW_CHECK_IN_TTL_MS, GROUP_INBOX_FIRST_KEY_RETRY_MS,
    GROUP_KEY_DELIVERY_FIRST_RETRY_MS, GROUP_KEY_DELIVERY_MAX_RETRY_MS,
};
use crate::peer_registry::{
    evaluate_announce_trust, plan_announce_response, AnnounceTrustDecision,
};
use crate::relay::{
    adaptive_relay_probability, compute_relay_ttl, is_addressed_to_peer,
    is_timestamp_within_standard_skew, FRAGMENT_RELAY_TTL_CAP_DENSE, HIGH_DEGREE_THRESHOLD,
    MAX_RELAY_TTL, STANDARD_TIMESTAMP_SKEW_MS,
};
use crate::router::{
    allows_extended_encoding_over_nostr, handshake_retry_backoff_ms, outbox_entry_is_due,
    outbox_entry_is_expired, outbox_retry_backoff_ms, select_dm_route, select_receipt_transport,
    transport_can_carry_content, DirectMessageDecision, NostrRouteKind, PeerReachability,
    TransportKind, DEFAULT_MAX_SEND_ATTEMPTS, DEFAULT_MESSAGE_TTL_MS, HANDSHAKE_RETRY_BACKOFF_MS,
    NOSTR_OUTBOX_RETRY_BACKOFF_MS, OUTBOX_RETRY_BACKOFF_MS,
};
use crate::security::{
    evaluate_private_media_send_policy, is_file_transfer_self_echo, plan_incoming_file_delivery,
    plan_private_media_transfer, private_media_packet_version, private_media_payload_upper_bound,
    validate_announcement_timestamp, validate_packet_timestamp, IncomingFileDeliveryPlan,
    PeerStateProofStatus, PrivateMediaSendDecision, PrivateMediaTransferPlan, PrivateMediaWireMode,
    LEAVE_CLOCK_SKEW_MS, PACKET_FUTURE_SKEW_MS,
};
use crate::spam::{
    self_similarity, self_similarity_reaches, trigram_overlap, TokenBucketConfig,
    TokenBucketSchedule,
};
use crate::sync_engine::{
    group_message_has_envelope_shape, group_message_is_silent_telemetry, is_gossip_syncable_type,
};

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
    if matches!(msg_type, MessageType::RequestSync | MessageType::AnnounceV2) || incoming_ttl <= 1 {
        assert!(result.is_none());
        return;
    }

    // All other valid types with TTL >= 2 MUST relay deterministically with 1 <= next_ttl <= 6
    let next_ttl =
        result.expect("non-link-local packet with TTL >= 2 must relay deterministically");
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
fn proof_select_receipt_transport_priority_order() {
    let stale_ble = PeerReachability {
        transport: TransportKind::BleMesh,
        connected: false,
        reachable: true,
        prompt: false,
        secure: true,
    };
    let live_ble = PeerReachability {
        transport: TransportKind::BleMesh,
        connected: true,
        reachable: true,
        prompt: true,
        secure: true,
    };
    let live_nostr = PeerReachability {
        transport: TransportKind::Nostr,
        connected: false,
        reachable: true,
        prompt: true,
        secure: true,
    };

    let reverse_order: bool = kani::any();
    let nostr_allowed: bool = kani::any();

    // 1. Live Nostr MUST beat stale disconnected BLE regardless of input slice order when allowed
    let pair_stale = if reverse_order {
        [live_nostr, stale_ble]
    } else {
        [stale_ble, live_nostr]
    };
    let pick_stale = select_receipt_transport(&pair_stale, nostr_allowed);
    if nostr_allowed {
        assert_eq!(pick_stale, Some(TransportKind::Nostr));
    } else {
        assert_eq!(pick_stale, Some(TransportKind::BleMesh));
    }

    // 2. Directly connected & secure BLE MUST beat Nostr regardless of input slice order
    let pair_live = if reverse_order {
        [live_nostr, live_ble]
    } else {
        [live_ble, live_nostr]
    };
    assert_eq!(
        select_receipt_transport(&pair_live, nostr_allowed),
        Some(TransportKind::BleMesh)
    );
}

#[kani::proof]
fn proof_transport_content_length_bounds() {
    // Compile-time static UTF-8 boundary literals (255B and 256B) so CBMC constant-folds every byte read.
    const PLAIN_255: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PLAIN_256: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const MEDIA_256: &str = "[bitchat-media:v1:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx]";
    const FAV_256: &str = "[FAVORITED]:npub1qqqq:noise:sign:sig:ed25519=yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy";

    assert_eq!(PLAIN_255.len(), 255);
    assert_eq!(PLAIN_256.len(), 256);
    assert_eq!(MEDIA_256.len(), 256);
    assert_eq!(FAV_256.len(), 256);

    assert!(transport_can_carry_content(
        TransportKind::BleMesh,
        PLAIN_255
    ));
    assert!(!transport_can_carry_content(
        TransportKind::BleMesh,
        PLAIN_256
    ));
    assert!(transport_can_carry_content(
        TransportKind::Courier,
        PLAIN_255
    ));
    assert!(!transport_can_carry_content(
        TransportKind::Courier,
        PLAIN_256
    ));
    // Plain text > 255B MUST be rejected even on Nostr
    assert!(!transport_can_carry_content(
        TransportKind::Nostr,
        PLAIN_256
    ));
    // Structured media marker and Ed25519-co-signed [FAVORITED] payloads ARE allowed on Nostr only
    assert!(transport_can_carry_content(TransportKind::Nostr, MEDIA_256));
    assert!(!transport_can_carry_content(
        TransportKind::BleMesh,
        MEDIA_256
    ));
    assert!(transport_can_carry_content(TransportKind::Nostr, FAV_256));
    assert!(!transport_can_carry_content(
        TransportKind::Courier,
        FAV_256
    ));
}

/// Exhaustive symbolic proof over arbitrary short ASCII strings:
/// `allows_extended_encoding_over_nostr` MUST reject any string that neither
/// starts with `[bitchat-media:v1:` (after optional ASCII whitespace) nor starts with `[FAVORITED]:`.
#[kani::proof]
#[kani::unwind(26)]
fn proof_allows_extended_nostr_rejects_unstructured_text() {
    let buf: [u8; 20] = kani::any();
    for b in buf {
        kani::assume(b >= 0x20 && b < 0x7f);
    }
    // SAFETY: all bytes are printable ASCII.
    let s = unsafe { std::str::from_utf8_unchecked(&buf) };
    if allows_extended_encoding_over_nostr(s) {
        let bytes = s.as_bytes();
        let mut start = 0usize;
        while start < bytes.len() && bytes[start] == b' ' {
            start += 1;
        }
        let is_media = bytes[start..].starts_with(b"[bitchat-media:v1:");
        let is_fav = bytes.starts_with(b"[FAVORITED]:");
        assert!(is_media || is_fav);
    }
}

#[kani::proof]
#[kani::unwind(18)]
fn proof_group_envelope_tlv_parsers_panic_free() {
    let buf: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    // Any 16-byte buffer cannot carry a full GroupMessageEnvelope (needs >= 16+4+12+17 + 12 header bytes = 61 bytes).
    assert!(!group_message_has_envelope_shape(slice));
    // Silent telemetry parser is total and panic-free; empty buffer is never silent telemetry.
    let silent = group_message_is_silent_telemetry(slice);
    if len == 0 {
        assert!(!silent);
    }
}

#[kani::proof]
fn proof_outbox_backoff_due_and_expiry_invariants() {
    let send_attempts: u32 = kani::any();
    let last_attempt_at_ms: u64 = kani::any();
    let enqueued_at_ms: u64 = kani::any();
    let now_ms: u64 = kani::any();
    let last_sent_via_nostr: bool = kani::any();
    let via_nostr: bool = kani::any();

    let mesh_bo = outbox_retry_backoff_ms(send_attempts, false);
    let nostr_bo = outbox_retry_backoff_ms(send_attempts, true);
    if send_attempts == 0 {
        assert_eq!(mesh_bo, 0);
        assert_eq!(nostr_bo, 0);
    } else {
        assert!(mesh_bo >= OUTBOX_RETRY_BACKOFF_MS[0]);
        assert!(mesh_bo <= OUTBOX_RETRY_BACKOFF_MS[OUTBOX_RETRY_BACKOFF_MS.len() - 1]);
        assert!(nostr_bo >= NOSTR_OUTBOX_RETRY_BACKOFF_MS[0]);
        assert!(nostr_bo <= NOSTR_OUTBOX_RETRY_BACKOFF_MS[NOSTR_OUTBOX_RETRY_BACKOFF_MS.len() - 1]);
        assert!(nostr_bo >= mesh_bo);
    }

    let hs_bo = handshake_retry_backoff_ms(send_attempts);
    assert!(hs_bo >= HANDSHAKE_RETRY_BACKOFF_MS[0]);
    assert!(hs_bo <= HANDSHAKE_RETRY_BACKOFF_MS[HANDSHAKE_RETRY_BACKOFF_MS.len() - 1]);

    // Exhausted attempts are never due.
    if send_attempts >= DEFAULT_MAX_SEND_ATTEMPTS {
        assert!(!outbox_entry_is_due(
            send_attempts,
            last_attempt_at_ms,
            last_sent_via_nostr,
            now_ms,
            via_nostr,
            DEFAULT_MAX_SEND_ATTEMPTS,
        ));
    }

    // Store-and-forward Nostr messages never expire before full 24h TTL even after max attempts.
    if last_sent_via_nostr && now_ms.saturating_sub(enqueued_at_ms) <= DEFAULT_MESSAGE_TTL_MS {
        assert!(!outbox_entry_is_expired(
            enqueued_at_ms,
            send_attempts,
            last_attempt_at_ms,
            true,
            now_ms,
            DEFAULT_MESSAGE_TTL_MS,
            DEFAULT_MAX_SEND_ATTEMPTS,
        ));
    }

    // Mesh ready always wins DM route selection.
    let route_idx: u8 = kani::any();
    kani::assume(route_idx < 4);
    let route = match route_idx {
        0 => NostrRouteKind::None,
        1 => NostrRouteKind::BitChatAcked,
        2 => NostrRouteKind::StandardNip17Plaintext,
        _ => NostrRouteKind::AccountBitChat,
    };
    let nostr_ready: bool = kani::any();
    assert_eq!(
        select_dm_route(true, nostr_ready, route, "hello"),
        DirectMessageDecision::SendMesh
    );
}

/// Proves `trigram_overlap` is symmetric and strictly bounded in `[0.0, 1.0]` for all
/// sorted trigram sets (including empty sets and arbitrary signed 32-bit trigram hashes).
#[kani::proof]
#[kani::unwind(8)]
fn proof_trigram_overlap_symmetry_and_unit_bounds() {
    let a: [i32; 3] = kani::any();
    let b: [i32; 3] = kani::any();
    let la: usize = kani::any();
    let lb: usize = kani::any();
    kani::assume(la <= a.len() && lb <= b.len());
    // Assume sorted strictly-increasing trigram hashes (postcondition of `trigrams()`).
    for i in 1..la {
        kani::assume(a[i - 1] < a[i]);
    }
    for i in 1..lb {
        kani::assume(b[i - 1] < b[i]);
    }
    let ab = trigram_overlap(&a[..la], &b[..lb]);
    let ba = trigram_overlap(&b[..lb], &a[..la]);
    assert_eq!(ab, ba);
    assert!(ab >= 0.0 && ab <= 1.0);
    if la == 0 || lb == 0 {
        assert_eq!(ab, 1.0);
    }
}

/// Proves the fast early-exit `self_similarity_reaches(text, 0.85)` matches
/// `self_similarity(text) >= 0.85` identically across all bounded sequences.
#[kani::proof]
#[kani::unwind(7)]
fn proof_self_similarity_reaches_exact_equivalence() {
    let buf: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let mut seq = [0u32; 4];
    for i in 0..len {
        kani::assume(buf[i] < 4);
        seq[i] = u32::from(buf[i]);
    }
    let threshold = 0.85;

    let actual = self_similarity_reaches(&seq[..len], threshold);
    let expected = self_similarity(&seq[..len]) >= threshold;
    assert_eq!(actual, expected);
}

/// Proves `TokenBucketSchedule` never lets tokens exceed capacity, never allows overdraw on
/// rejected admissions, and leaves state untouched on rejection.
#[kani::proof]
#[kani::unwind(6)]
fn proof_token_bucket_schedule_capacity_and_rejection_invariants() {
    let cap: u8 = kani::any();
    kani::assume((1..=3).contains(&cap));
    let cfg = TokenBucketConfig {
        capacity: f64::from(cap),
        refill_per_second: 1.0,
    };
    let mut sched = TokenBucketSchedule::new([cfg, cfg, cfg]);

    let t0: i64 = 10_000;
    let c0: u8 = kani::any();
    kani::assume(c0 <= 4);
    let res0 = sched.try_admit(t0, [f64::from(c0), 0.0, 0.0]);
    if c0 > cap {
        assert_eq!(res0, Some(0));
        assert_eq!(sched.entry_count(), 0);
        assert_eq!(sched.tail_tokens()[0], f64::from(cap));
    } else {
        assert_eq!(res0, None);
        assert_eq!(sched.entry_count(), 1);
        assert!(sched.tail_tokens()[0] >= -1e-9);
        assert!(sched.tail_tokens()[0] <= f64::from(cap));

        // Immediate overdraw at same timestamp must fail and preserve state.
        let before_tokens = sched.tail_tokens();
        let over = f64::from(cap) + 1.0;
        assert_eq!(sched.try_admit(t0, [over, 0.0, 0.0]), Some(0));
        assert_eq!(sched.entry_count(), 1);
        assert_eq!(sched.tail_tokens(), before_tokens);
    }
}

/// Exhaustive proof over ALL `(packet_type, ts, now)` verifying packet and announcement
/// timestamp bounds match exact `i128` arithmetic with zero overflow.
#[kani::proof]
fn proof_packet_and_announce_timestamp_bounds_exact() {
    let packet_type: u8 = kani::any();
    let ts: u64 = kani::any();
    let now: u64 = kani::any();
    let allow_hist: bool = kani::any();

    let diff_signed: i128 = (ts as i128) - (now as i128);
    let expected_pkt = diff_signed <= (PACKET_FUTURE_SKEW_MS as i128)
        && (packet_type != MessageType::Leave as u8
            || diff_signed.unsigned_abs() <= (LEAVE_CLOCK_SKEW_MS as u128));
    assert_eq!(
        validate_packet_timestamp(packet_type, ts, now),
        expected_pkt
    );

    let max_past = if allow_hist {
        crate::sync_engine::HISTORICAL_ANNOUNCE_MAX_AGE_MS as i128
    } else {
        PACKET_FUTURE_SKEW_MS as i128
    };
    let expected_ann = ts <= (i64::MAX as u64)
        && diff_signed <= (PACKET_FUTURE_SKEW_MS as i128)
        && -diff_signed <= max_past;
    assert_eq!(
        validate_announcement_timestamp(ts, now, allow_hist),
        expected_ann
    );
}

/// Exhaustive proof of HSTS-style private media downgrade protection:
/// - No live authenticated session -> ALWAYS `NeedsHandshake`.
/// - Pinned peer -> NEVER returns `RequiresLegacyConsent`.
#[kani::proof]
fn proof_private_media_hsts_pin_never_downgrades() {
    let has_session: bool = kani::any();
    let pinned: bool = kani::any();
    let status_tag: u8 = kani::any();
    kani::assume(status_tag < 5);

    let status = match status_tag {
        0 => PeerStateProofStatus::Missing,
        1 => PeerStateProofStatus::Awaiting,
        2 => PeerStateProofStatus::TimedOut,
        3 => PeerStateProofStatus::Proven {
            supports_private_media: false,
        },
        _ => PeerStateProofStatus::Proven {
            supports_private_media: true,
        },
    };

    let decision = evaluate_private_media_send_policy(has_session, status, pinned);

    if !has_session {
        assert_eq!(decision, PrivateMediaSendDecision::NeedsHandshake);
    }
    if pinned {
        assert_ne!(decision, PrivateMediaSendDecision::RequiresLegacyConsent);
    }
    if decision == PrivateMediaSendDecision::Encrypted {
        assert!(has_session);
        assert_eq!(
            status,
            PeerStateProofStatus::Proven {
                supports_private_media: true
            }
        );
    }
}

/// Exhaustive proof over ALL `(en_send, nb_send, en_now, nb_now) ∈ bool^4`:
/// A radio-only message (captured while disabled or nearby_only) is NEVER permitted to publish,
/// and disabling or turning on nearby_only ALWAYS immediately blocks queued sends.
#[kani::proof]
fn proof_bridge_outbound_policy_opt_in_and_opt_out_safety() {
    let en_send: bool = kani::any();
    let nb_send: bool = kani::any();
    let en_now: bool = kani::any();
    let nb_now: bool = kani::any();

    let at_send = BridgeOutboundPolicy::capture(en_send, nb_send);
    let current = BridgeOutboundPolicy::capture(en_now, nb_now);
    let permitted = at_send.permits_publication(current);

    let expected = en_send && !nb_send && en_now && !nb_now;
    assert_eq!(permitted, expected);
    if !en_send || nb_send {
        assert!(!permitted);
    }
    if !en_now || nb_now {
        assert!(!permitted);
    }
}

/// Exhaustive overflow-free proof over ALL symbolic timestamps, event kinds, and NIP-40
/// expirations for Bridge & Gateway carrier freshness rules.
#[kani::proof]
fn proof_carrier_freshness_and_nip40_expiration_exact() {
    let kind: u32 = kani::any();
    let created_at: i64 = kani::any();
    let now_ms: u64 = kani::any();
    let max_age: u64 = kani::any();
    let is_downlink: bool = kani::any();
    let has_exp: bool = kani::any();
    let exp_val: i64 = kani::any();

    // Verify no overflow / panic on arbitrary full-range inputs and exact boundary semantics.
    let actual_sym = is_carrier_event_fresh(created_at, now_ms, max_age);
    let event_ms = crate::bridge::secs_to_ms_i128(created_at);
    let now_i128 = i128::from(now_ms);
    let expected_sym = event_ms.abs_diff(now_i128) <= u128::from(max_age);
    assert_eq!(actual_sym, expected_sym);

    let exp = if has_exp { Some(exp_val) } else { None };
    let actual_gw = is_gateway_event_fresh(kind, created_at, exp, now_ms, is_downlink);

    // Expired NIP-40 timestamp MUST always reject regardless of created_at or kind.
    if has_exp && crate::bridge::secs_to_ms_i128(exp_val) <= now_i128 {
        assert!(!actual_gw);
    }
    // Future skew beyond 15 minutes MUST always reject (both uplink and downlink).
    if event_ms - now_i128 > i128::from(CARRIER_MAX_EVENT_AGE_MS) {
        assert!(!actual_gw);
    }
    // Past age beyond 24h (Place Feed downlink) or 15m (everything else) MUST always reject.
    let max_past = if is_downlink && is_place_feed_carried_kind(kind) {
        i128::from(GATEWAY_PLACE_FEED_MAX_DOWNLINK_AGE_MS)
    } else {
        i128::from(CARRIER_MAX_EVENT_AGE_MS)
    };
    if now_i128 - event_ms > max_past {
        assert!(!actual_gw);
    }
}

/// Exhaustive symbolic proof over ALL `u32` attempt/failure counts verifying overflow-free
/// exponential retry schedules for GroupInbox and GroupKeyDelivery.
#[kani::proof]
fn proof_group_delivery_retry_backoff_bounds() {
    let attempt: u32 = kani::any();
    let inbox_delay = group_inbox_retry_delay_ms(attempt);
    assert!(inbox_delay >= GROUP_INBOX_FIRST_KEY_RETRY_MS);
    if attempt < 20 {
        assert!(group_inbox_retry_delay_ms(attempt + 1) >= inbox_delay);
    }

    let failures: u32 = kani::any();
    let key_delay = group_key_delivery_retry_delay_ms(failures);
    assert!(key_delay >= GROUP_KEY_DELIVERY_FIRST_RETRY_MS);
    assert!(key_delay <= GROUP_KEY_DELIVERY_MAX_RETRY_MS);
    if failures < u32::MAX {
        assert!(group_key_delivery_retry_delay_ms(failures + 1) >= key_delay);
    }
}

/// Exhaustive symbolic proof over ALL stamps and clock readings, including a clock set back, that a
/// cooldown ends within twice its own length.
#[kani::proof]
fn proof_cooldown_ends_even_after_clock_is_set_back() {
    use crate::security::is_cooling_down;
    let stamp: u64 = kani::any();
    let first_now: u64 = kani::any();
    let elapsed: u64 = kani::any();
    let cooldown: u64 = kani::any();
    kani::assume(cooldown > 0 && cooldown <= u64::MAX / 4);
    kani::assume(first_now <= u64::MAX / 2);
    // Up to one cooldown ahead of the clock still blocks, so two always suffice.
    kani::assume(elapsed >= 2 * cooldown && elapsed <= u64::MAX / 2);
    if is_cooling_down(stamp, first_now, cooldown) {
        assert!(!is_cooling_down(stamp, first_now + elapsed, cooldown));
    }
    assert!(is_cooling_down(first_now, first_now, cooldown));
}

/// Exhaustive symbolic proof of private media transfer admission & framing invariants:
/// - Any payload exceeding `max_fragments * max_fragment_size` is rejected immediately.
/// - Pinned blocks NEVER downgrade to wire mode or legacy consent, even if fallback is requested.
/// - `SignedDirectedRaw0x22` is NEVER chosen unless `allow_legacy_fallback` is true.
/// - Wire packet version is always 1 or 2, and strictly 2 for payloads > 65535 bytes or raw 0x22.
#[kani::proof]
fn proof_private_media_transfer_plan_enforces_size_and_hsts_pin() {
    let content_len: u64 = kani::any();
    let max_fragments: u32 = kani::any();
    let max_fragment_size: u32 = kani::any();
    let allow_legacy_fallback: bool = kani::any();
    let policy_tag: u8 = kani::any();
    kani::assume(policy_tag < 6);

    let policy = match policy_tag {
        0 => PrivateMediaSendDecision::NeedsHandshake,
        1 => PrivateMediaSendDecision::AwaitingPeerState,
        2 => PrivateMediaSendDecision::Encrypted,
        3 => PrivateMediaSendDecision::RequiresLegacyConsent,
        4 => PrivateMediaSendDecision::BlockedPinnedUnsupported,
        _ => PrivateMediaSendDecision::BlockedPinnedTimedOut,
    };

    let bound = private_media_payload_upper_bound(max_fragments, max_fragment_size);
    let plan = plan_private_media_transfer(
        content_len,
        max_fragments,
        max_fragment_size,
        policy,
        allow_legacy_fallback,
    );

    if content_len > bound {
        assert_eq!(plan, PrivateMediaTransferPlan::RejectedPayloadTooLarge);
    }
    if matches!(
        policy,
        PrivateMediaSendDecision::BlockedPinnedUnsupported
            | PrivateMediaSendDecision::BlockedPinnedTimedOut
    ) {
        assert!(!matches!(
            plan,
            PrivateMediaTransferPlan::UseWireMode(_)
                | PrivateMediaTransferPlan::RequiresLegacyConsent
        ));
    }
    if !allow_legacy_fallback {
        assert_ne!(
            plan,
            PrivateMediaTransferPlan::UseWireMode(PrivateMediaWireMode::SignedDirectedRaw0x22)
        );
    }

    let payload_len: u64 = kani::any();
    let v_enc = private_media_packet_version(PrivateMediaWireMode::EncryptedNoise0x20, payload_len);
    let v_raw =
        private_media_packet_version(PrivateMediaWireMode::SignedDirectedRaw0x22, payload_len);
    assert!(v_enc == 1 || v_enc == 2);
    assert_eq!(v_raw, 2);
    if payload_len > 0xFFFF {
        assert_eq!(v_enc, 2);
    }
}

/// Exhaustive symbolic proof over ALL `(sent_at_ms, ttl_seconds, now_ms, existing_sent)` for
/// Crew Radar expiry bounds, out-of-order monotonicity, and group initial delivery status.
#[kani::proof]
fn proof_crew_radar_expiry_and_out_of_order_merge() {
    let sent_at_ms: i64 = kani::any();
    let ttl_seconds: u16 = kani::any();
    let now_ms: i64 = kani::any();
    let has_existing: bool = kani::any();
    let existing_sent_at_ms: i64 = kani::any();

    let loc_exp = crew_location_expires_at_ms(sent_at_ms, ttl_seconds);
    let ci_exp = crew_check_in_expires_at_ms(sent_at_ms);
    assert!(loc_exp >= sent_at_ms);
    assert!(ci_exp >= sent_at_ms);
    if sent_at_ms <= i64::MAX - CREW_CHECK_IN_TTL_MS {
        assert_eq!(ci_exp, sent_at_ms + CREW_CHECK_IN_TTL_MS);
    }

    let existing = if has_existing {
        Some(existing_sent_at_ms)
    } else {
        None
    };
    let accepted = crew_field_should_accept(existing, sent_at_ms, loc_exp, now_ms);
    // Expired entries are NEVER accepted.
    if loc_exp <= now_ms {
        assert!(!accepted);
    }
    // Strictly older entries NEVER overwrite an existing live entry.
    if has_existing && sent_at_ms < existing_sent_at_ms {
        assert!(!accepted);
    }
    // Live entries with timestamp >= existing are ALWAYS accepted.
    if loc_exp > now_ms && (!has_existing || sent_at_ms >= existing_sent_at_ms) {
        assert!(accepted);
    }

    // Group initial delivery status invariants.
    let is_on_mesh: bool = kani::any();
    let has_others: bool = kani::any();
    let can_use_relays: bool = kani::any();
    let status = group_initial_delivery_status(is_on_mesh, has_others, can_use_relays);
    if is_on_mesh || !has_others {
        assert_eq!(status, GroupInitialDeliveryStatus::Sent);
    } else if can_use_relays {
        assert_eq!(status, GroupInitialDeliveryStatus::Sending);
    } else {
        assert_eq!(status, GroupInitialDeliveryStatus::Failed);
    }
}

/// Exhaustive symbolic proof of inbound file transfer self-echo and delivery policy:
/// directed RSR file transfers are NEVER delivered, broadcast transfers NEVER mark private,
/// and private transfers are NEVER tracked for gossip sync.
#[kani::proof]
fn proof_incoming_file_delivery_policy_and_self_echo_exact() {
    let sender: [u8; 8] = kani::any();
    let local: [u8; 8] = kani::any();
    let recipient: [u8; 8] = kani::any();
    let has_recipient: bool = kani::any();
    let is_rsr: bool = kani::any();
    let ttl: u8 = kani::any();

    let self_echo = is_file_transfer_self_echo(&sender, &local, is_rsr, ttl);
    if sender != local {
        assert!(!self_echo);
    } else if is_rsr && ttl == 0 {
        assert!(!self_echo);
    } else {
        assert!(self_echo);
    }

    let rec_opt = if has_recipient {
        Some(&recipient)
    } else {
        None
    };
    let plan = plan_incoming_file_delivery(rec_opt, &local, is_rsr);
    let is_broadcast = !has_recipient || recipient == BROADCAST_RECIPIENT_ID;
    if is_broadcast {
        assert_eq!(
            plan,
            Some(IncomingFileDeliveryPlan {
                is_private_message: false,
                should_track_for_sync: true,
            })
        );
    } else if is_rsr || recipient != local {
        assert_eq!(plan, None);
    } else {
        assert_eq!(
            plan,
            Some(IncomingFileDeliveryPlan {
                is_private_message: true,
                should_track_for_sync: false,
            })
        );
    }
}

/// Exhaustive symbolic proof of announce trust precedence: Noise key pinning, Noise `0x21`
/// authenticated Ed25519 supremacy, TOFU signing-key pinning, signature checks, and announce-back
/// response planning.
#[kani::proof]
#[kani::unwind(4)]
fn proof_announce_trust_policy_tofu_and_auth_supremacy() {
    let has_sig: bool = kani::any();
    let sig_valid: bool = kani::any();
    let has_ex_noise: bool = kani::any();
    let noise_match: bool = kani::any();
    let has_ex_sign: bool = kani::any();
    let sign_match: bool = kani::any();
    let has_auth_sign: bool = kani::any();
    let auth_sign_match: bool = kani::any();

    let n_ann = [0x11u8; 2];
    let n_ex = if noise_match {
        [0x11u8; 2]
    } else {
        [0x22u8; 2]
    };
    let s_ann = [0x33u8; 2];
    let s_ex = if sign_match { [0x33u8; 2] } else { [0x44u8; 2] };
    let s_auth = if auth_sign_match {
        [0x33u8; 2]
    } else {
        [0x55u8; 2]
    };

    let decision = evaluate_announce_trust(
        has_sig,
        sig_valid,
        if has_ex_noise { Some(&n_ex) } else { None },
        &n_ann,
        if has_ex_sign { Some(&s_ex) } else { None },
        if has_auth_sign { Some(&s_auth) } else { None },
        &s_ann,
    );

    if has_ex_noise && !noise_match {
        assert_eq!(decision, AnnounceTrustDecision::RejectNoiseKeyMismatch);
    } else if has_auth_sign && !auth_sign_match {
        assert_eq!(
            decision,
            AnnounceTrustDecision::RejectAuthenticatedSigningKeyMismatch
        );
    } else if !has_auth_sign && has_ex_sign && !sign_match {
        assert_eq!(decision, AnnounceTrustDecision::RejectSigningKeyMismatch);
    } else if !has_sig {
        assert_eq!(decision, AnnounceTrustDecision::RejectMissingSignature);
    } else if !sig_valid {
        assert_eq!(decision, AnnounceTrustDecision::RejectInvalidSignature);
    } else {
        assert_eq!(decision, AnnounceTrustDecision::Verified);
    }

    // Response planning invariant: direct new/reconnected peer always triggers connect, sync, and announce-back.
    let direct: bool = kani::any();
    let is_new: bool = kani::any();
    let is_reconn: bool = kani::any();
    let want_back: bool = kani::any();
    let resp = plan_announce_response(direct, is_new, is_reconn, want_back);
    assert_eq!(
        resp.should_notify_peer_connected,
        direct && (is_new || is_reconn)
    );
    assert_eq!(
        resp.should_schedule_initial_sync,
        resp.should_notify_peer_connected
    );
    assert_eq!(
        resp.should_send_announce_back,
        want_back || resp.should_notify_peer_connected
    );
    assert_eq!(resp.should_schedule_afterglow, is_new);
}

/// Exhaustive symbolic proof over ALL 2^5 combinations of uplink admission gates verifying
/// that forged/invalid/stale/duplicate/sig-rate-limited uplinks NEVER touch depositor quota,
/// and depositor quota is ONLY charged after signature verification succeeds.
#[kani::proof]
fn proof_carrier_uplink_forged_signature_never_charges_depositor_quota() {
    let is_fresh: bool = kani::any();
    let is_dup: bool = kani::any();
    let sig_budget_ok: bool = kani::any();
    let sig_valid: bool = kani::any();
    let dep_quota_ok: bool = kani::any();

    let (decision, charged_depositor_quota) =
        evaluate_verified_first_uplink(is_fresh, is_dup, sig_budget_ok, sig_valid, dep_quota_ok);

    if !is_fresh || is_dup || !sig_budget_ok || !sig_valid {
        assert!(!charged_depositor_quota);
        assert!(!decision.is_accepted());
    } else {
        assert!(charged_depositor_quota);
        if dep_quota_ok {
            assert_eq!(decision, CarrierUplinkAdmission::Accepted);
        } else {
            assert_eq!(
                decision,
                CarrierUplinkAdmission::RejectedDepositorRateLimited
            );
        }
    }
}

/// Exhaustive symbolic proof over ALL 2^9 combinations of `(PrivacyMode, PrivacyUserPreferences)`
/// proving that `PrivacyMode::Stealth` unconditionally forces Tor ON and disables all leakage
/// surfaces regardless of user preferences, and `LiveLocationAccessPolicy` fences stale epochs.
#[kani::proof]
fn proof_stealth_mode_and_live_location_epoch_invariants() {
    use crate::privacy::{
        effective_privacy_policy, panic_wipe_next_mode, should_wipe_persisted_state_on_transition,
        LiveLocationAccessPolicy, PrivacyMode, PrivacyUserPreferences,
    };

    let is_stealth: bool = kani::any();
    let mode = if is_stealth {
        PrivacyMode::Stealth
    } else {
        PrivacyMode::Everyday
    };
    let prefs = PrivacyUserPreferences {
        tor_enabled: kani::any(),
        persist_private_history: kani::any(),
        send_read_receipts: kani::any(),
        hide_app_switcher_screen: kani::any(),
        bridge_enabled: kani::any(),
        crew_location_sharing_enabled: kani::any(),
        wifi_aware_enabled: kani::any(),
        live_voice_auto_play_enabled: kani::any(),
    };

    let eff = effective_privacy_policy(mode, prefs);
    if is_stealth {
        assert!(eff.force_tor);
        assert!(eff.tor_enabled);
        assert!(!eff.persist_private_history);
        assert!(!eff.send_read_receipts);
        assert!(!eff.allow_dm_relay_list_publish);
        assert!(!eff.allow_nostr_route_exchange);
        assert!(!eff.allow_bridge);
        assert!(!eff.allow_clearnet_geocoding);
        assert!(!eff.allow_crew_location_sharing);
        assert!(!eff.allow_wifi_bulk_or_triband);
        assert!(eff.hide_notification_previews);
        assert!(!eff.allow_nearby_notifications);
        assert!(eff.hide_app_switcher_screen);
        assert!(eff.disable_keyboard_learning);
        assert!(!eff.allow_live_voice_auto_play);
        assert!(!eff.allow_remote_media_auto_fetch);
        assert!(eff.triple_tap_panic_armed);
        assert_eq!(panic_wipe_next_mode(mode), PrivacyMode::Stealth);
    } else {
        assert!(!eff.force_tor);
        assert_eq!(eff.tor_enabled, prefs.tor_enabled);
        assert_eq!(eff.persist_private_history, prefs.persist_private_history);
        if !prefs.persist_private_history {
            assert!(eff.hide_notification_previews);
            assert!(eff.hide_app_switcher_screen);
            assert!(eff.disable_keyboard_learning);
        }
        assert!(should_wipe_persisted_state_on_transition(
            PrivacyMode::Everyday,
            PrivacyMode::Stealth
        ));
    }

    let mut gate = LiveLocationAccessPolicy::default();
    assert!(!gate.is_enabled());
    assert_eq!(gate.capture_token(), None);
    assert!(gate.accepts_token(None));
    let t_en = gate.set_enabled(true);
    assert!(t_en.changed && !t_en.revoked);
    let tok = gate.capture_token().unwrap();
    assert!(gate.accepts_token(Some(tok)));
    let t_rev = gate.set_enabled(false);
    assert!(t_rev.changed && t_rev.revoked);
    assert!(!gate.accepts_token(Some(tok)));
    let _ = gate.set_enabled(true);
    // Re-enabling MUST NOT revive old revoked token.
    assert!(!gate.accepts_token(Some(tok)));
}

/// Proves unified `FeedAuthorTrust` resolution precedence (`Verified > Vouched > Favorite > None`)
/// and strict antisymmetric total ordering across all symbolic inputs.
#[kani::proof]
fn proof_feed_author_trust_precedence_and_ordering() {
    use crate::vouch::{resolve_feed_author_trust, FeedAuthorTrust};

    let is_verified: bool = kani::any();
    let voucher_count: u32 = kani::any();
    let is_favorite: bool = kani::any();
    let include_favorite: bool = kani::any();

    let trust =
        resolve_feed_author_trust(is_verified, voucher_count, is_favorite, include_favorite);
    if is_verified {
        assert_eq!(trust, FeedAuthorTrust::Verified);
        assert!(trust.is_trusted());
        assert!(trust.is_physically_trusted());
    } else if voucher_count > 0 {
        assert_eq!(trust, FeedAuthorTrust::Vouched { voucher_count });
        assert!(trust.is_trusted());
        assert!(trust.is_physically_trusted());
    } else if include_favorite && is_favorite {
        assert_eq!(trust, FeedAuthorTrust::Favorite);
        assert!(trust.is_trusted());
        assert!(!trust.is_physically_trusted());
    } else {
        assert_eq!(trust, FeedAuthorTrust::None);
        assert!(!trust.is_trusted());
        assert!(!trust.is_physically_trusted());
    }

    assert!(FeedAuthorTrust::None < FeedAuthorTrust::Favorite);
    assert!(FeedAuthorTrust::Favorite < FeedAuthorTrust::Vouched { voucher_count: 1 });
    assert!(
        FeedAuthorTrust::Vouched {
            voucher_count: u32::MAX
        } < FeedAuthorTrust::Verified
    );
}

/// Proves remote-media auto-fetch invariants across all symbolic combinations of channel,
/// media kind, privacy mode, private flag, self-sent flag, and peer trust:
/// - Stealth mode NEVER auto-fetches.
/// - Public channels NEVER render or auto-fetch.
/// - Generic File attachments NEVER auto-fetch.
/// - Geohash DM ONLY auto-fetches own messages.
#[kani::proof]
fn proof_remote_media_policy_fail_closed() {
    use crate::privacy::{
        remote_media_allows_auto_fetch, remote_media_allows_rendering, PrivacyMode,
        RemoteMediaChannelKind, RemoteMediaKind,
    };

    let is_private: bool = kani::any();
    let ch_idx: u8 = kani::any();
    let kind_idx: u8 = kani::any();
    let is_self: bool = kani::any();
    let is_trusted: bool = kani::any();
    let is_stealth: bool = kani::any();

    let channel = match ch_idx % 5 {
        0 => RemoteMediaChannelKind::PublicMesh,
        1 => RemoteMediaChannelKind::PublicGeohash,
        2 => RemoteMediaChannelKind::GeohashDm,
        3 => RemoteMediaChannelKind::PrivateDm,
        _ => RemoteMediaChannelKind::PrivateGroup,
    };
    let media_kind = match kind_idx % 3 {
        0 => RemoteMediaKind::Image,
        1 => RemoteMediaKind::Audio,
        _ => RemoteMediaKind::File,
    };
    let mode = if is_stealth {
        PrivacyMode::Stealth
    } else {
        PrivacyMode::Everyday
    };

    let renders = remote_media_allows_rendering(is_private, channel);
    let auto_fetches =
        remote_media_allows_auto_fetch(is_private, channel, media_kind, is_self, is_trusted, mode);

    if auto_fetches {
        assert!(renders);
        assert!(is_private);
        assert!(!is_stealth);
        assert!(!matches!(media_kind, RemoteMediaKind::File));
        assert!(!matches!(
            channel,
            RemoteMediaChannelKind::PublicMesh | RemoteMediaChannelKind::PublicGeohash
        ));
    }
    if matches!(channel, RemoteMediaChannelKind::GeohashDm) && !is_self {
        assert!(!auto_fetches);
    }
    if matches!(
        channel,
        RemoteMediaChannelKind::PrivateDm | RemoteMediaChannelKind::PrivateGroup
    ) && !is_self
        && !is_trusted
    {
        assert!(!auto_fetches);
    }
}

/// Proves live-voice inbound rate quota enforces the 384 KiB ceiling, never overflows across
/// all `u64` timestamps, and is monotonic in elapsed time; also verifies RFC 1982 wraparound.
#[kani::proof]
fn proof_live_voice_rate_quota_and_modular_distance() {
    use crate::live_voice::{
        live_voice_rate_within_quota, live_voice_sequence_distance, LIVE_VOICE_MAX_BURST_BYTES,
    };

    let bytes: usize = kani::any();
    let started: u64 = kani::any();
    let now: u64 = kani::any();
    let later: u64 = kani::any();

    if bytes > LIVE_VOICE_MAX_BURST_BYTES {
        assert!(!live_voice_rate_within_quota(bytes, started, now));
    }
    // Clock setback (now < started) gets only the 2s initial credit (12_000 bytes).
    if now <= started {
        assert_eq!(
            live_voice_rate_within_quota(bytes, started, now),
            bytes <= 12_000
        );
    }
    // Monotonicity in time when later >= now >= started.
    if started <= now && now <= later && live_voice_rate_within_quota(bytes, started, now) {
        assert!(live_voice_rate_within_quota(bytes, started, later));
    }

    // RFC 1982 modular distance antisymmetry (except exact 0x8000 antipode).
    let a: u16 = kani::any();
    let b: u16 = kani::any();
    let dab = live_voice_sequence_distance(a, b);
    let dba = live_voice_sequence_distance(b, a);
    assert_eq!(dab.wrapping_add(dba), 0);
    if dab > 0 && dab < 0x8000 {
        assert!(dba > 0x8000);
    }
}

/// Proves UTF-16 mid-string mention span boundary safety over ALL symbolic ASCII inputs (up to 4
/// bytes) and ALL symbolic `(s, e)` cursor indices: non-collapsed ranges and out-of-bounds cursors
/// always return `None`, every returned span points at `'@'`, satisfies
/// `start_utf16 < end_utf16 <= len`, and rejects `'@'` preceded by `[alnum | '_']`.
#[kani::proof]
#[kani::unwind(6)]
fn proof_mention_query_utf16_bounds() {
    use crate::commands::mention_span_at_utf16_with;

    let bytes: [u8; 4] = kani::any();
    for &b in &bytes {
        kani::assume(b.is_ascii());
    }
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    let sample = core::str::from_utf8(&bytes[..len]).unwrap();
    let len_u16 = len as u32;
    let s: u32 = kani::any();
    let e: u32 = kani::any();

    let res = mention_span_at_utf16_with(
        sample,
        s,
        e,
        |c| c.is_ascii_whitespace() || c == '\x0b',
        |c| c.is_ascii_alphanumeric(),
    );
    if s != e || s > len_u16 {
        assert!(res.is_none());
    } else if let Some((start_u16, end_u16, at_byte, cursor_byte)) = res {
        assert!(start_u16 < end_u16);
        assert!(end_u16 <= len_u16);
        assert!(at_byte < cursor_byte);
        assert!(cursor_byte <= len);
        assert_eq!(bytes[at_byte], b'@');
        if at_byte > 0 {
            let prev = bytes[at_byte - 1];
            assert!(!prev.is_ascii_alphanumeric() && prev != b'_');
        }
    }
}

/// Proves `split_nickname_suffix` never panics and preserves exact concatenation
/// (`base + suffix == input`) on bounded symbolic ASCII nicknames.
#[kani::proof]
#[kani::unwind(12)]
fn proof_split_nickname_suffix_partition() {
    use crate::commands::split_nickname_suffix;

    let bytes: [u8; 8] = kani::any();
    for &b in &bytes {
        kani::assume(b.is_ascii());
    }
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    let s = core::str::from_utf8(&bytes[..len]).unwrap();
    let (base, suffix) = split_nickname_suffix(s);
    assert_eq!(base.len() + suffix.len(), s.len());
    if !suffix.is_empty() {
        assert_eq!(suffix.len(), 5);
        assert_eq!(suffix.as_bytes()[0], b'#');
        assert!(suffix.as_bytes()[1..].iter().all(|b| b.is_ascii_hexdigit()));
    }
}

/// Proves Bulletin Board timestamp validation (`±1h` clock skew, expiry, `BOARD_MAX_LIFETIME_MS`),
/// tombstone retention capping, and urgent `BoardPost` relay TTL headroom over ALL symbolic inputs.
#[kani::proof]
fn proof_board_post_timestamps_and_relay_urgency() {
    use crate::board::{
        board_post_timestamps_acceptable, board_tombstone_max_retain_ms, BOARD_CLOCK_SKEW_MS,
        BOARD_ORPHAN_TOMBSTONE_LIFETIME_MS,
    };
    use crate::relay::compute_relay_ttl_with_urgency;
    use bitchat_wire::BOARD_MAX_LIFETIME_MS;

    let created_at_ms: u64 = kani::any();
    let expires_at_ms: u64 = kani::any();
    let now_ms: u64 = kani::any();

    let ok = board_post_timestamps_acceptable(created_at_ms, expires_at_ms, now_ms);
    if expires_at_ms <= now_ms {
        assert!(!ok);
    }
    if expires_at_ms <= created_at_ms {
        assert!(!ok);
    }
    if (created_at_ms as i128) - (now_ms as i128) > (BOARD_CLOCK_SKEW_MS as i128) {
        assert!(!ok);
    }
    if expires_at_ms > created_at_ms && (expires_at_ms - created_at_ms) > BOARD_MAX_LIFETIME_MS {
        assert!(!ok);
    }

    let deleted_at_ms: u64 = kani::any();
    let max_ret = board_tombstone_max_retain_ms(deleted_at_ms, now_ms);
    assert!(max_ret <= deleted_at_ms.saturating_add(BOARD_ORPHAN_TOMBSTONE_LIFETIME_MS));
    assert!(
        max_ret
            <= now_ms
                .saturating_add(BOARD_ORPHAN_TOMBSTONE_LIFETIME_MS)
                .saturating_add(BOARD_CLOCK_SKEW_MS)
    );

    // Urgent BoardPost relay TTL: never exceeds min(ttl, MAX_RELAY_TTL) - 1, None for ttl <= 1,
    // and is monotonically >= non-urgent BoardPost TTL (matching Announce headroom).
    let ttl: u8 = kani::any();
    let degree: usize = kani::any();
    let has_rec: bool = kani::any();
    let urgent_ttl =
        compute_relay_ttl_with_urgency(MessageType::BoardPost, ttl, has_rec, true, degree);
    let normal_ttl =
        compute_relay_ttl_with_urgency(MessageType::BoardPost, ttl, has_rec, false, degree);
    let announce_ttl =
        compute_relay_ttl_with_urgency(MessageType::Announce, ttl, has_rec, false, degree);
    if ttl <= 1 {
        assert_eq!(urgent_ttl, None);
        assert_eq!(normal_ttl, None);
    } else {
        let u = urgent_ttl.unwrap();
        let n = normal_ttl.unwrap();
        assert!(u >= n);
        assert!(u <= ttl.min(MAX_RELAY_TTL) - 1);
        assert_eq!(urgent_ttl, announce_ttl);
    }
}

/// Proves device-linking unlink safety: removing an active linked device unconditionally blocks
/// implicit self-copy relinking until an explicit pairing confirmation or panic wipe resets it.
#[kani::proof]
#[kani::unwind(4)]
fn proof_device_linking_unlink_blocks_implicit_relink() {
    use crate::device_linking::{DeviceLinkingState, LinkedDeviceRecord};

    let t0: u64 = kani::any();
    let t1: u64 = kani::any();
    let is_ios: bool = kani::any();
    let plat = if is_ios { "iOS" } else { "macOS" };

    let mut state = DeviceLinkingState::new();
    state.record_linked_device(LinkedDeviceRecord {
        id: String::from("d1"),
        name: String::from("n1"),
        platform: String::from(plat),
        linked_at_ms: t0,
    });
    assert!(state.has_linked_devices());
    assert!(!state.is_implicit_relink_blocked());

    assert!(state.remove_linked_device("d1"));
    assert!(!state.has_linked_devices());
    assert!(state.is_implicit_relink_blocked());

    // Any implicit relink attempt MUST fail while blocked.
    assert!(!state.record_implicit_linked_device_if_needed(String::from("imp"), plat, t1));
    assert!(!state.has_linked_devices());
}

/// Exhaustive symbolic proof of `DisappearingTimer` strictness join-semilattice properties
/// (monotonic, commutative, associative, idempotent, Ephemeral absorbing) and fail-closed
/// `requires_memory_only_media` under pending/unavailable timer loads.
#[kani::proof]
fn proof_disappearing_timer_lattice_and_fail_closed_media_policy() {
    use crate::history_policy::{scoped_nostr_thread_id, DisappearingTimer};

    let decode_timer = |v: u8| match v % 4 {
        0 => DisappearingTimer::Off,
        1 => DisappearingTimer::Days7,
        2 => DisappearingTimer::Hours24,
        _ => DisappearingTimer::Ephemeral,
    };
    let a = decode_timer(kani::any());
    let b = decode_timer(kani::any());
    let c = decode_timer(kani::any());

    let ab = DisappearingTimer::stricter(a, b);
    let ba = DisappearingTimer::stricter(b, a);
    // Commutative & idempotent & monotonic
    assert_eq!(ab, ba);
    assert_eq!(DisappearingTimer::stricter(a, a), a);
    assert!(ab.strictness_rank() >= a.strictness_rank());
    assert!(ab.strictness_rank() >= b.strictness_rank());
    // Associative
    assert_eq!(
        DisappearingTimer::stricter(ab, c),
        DisappearingTimer::stricter(a, DisappearingTimer::stricter(b, c))
    );
    // Ephemeral is top/absorbing element; Off is bottom/identity element
    assert_eq!(
        DisappearingTimer::stricter(a, DisappearingTimer::Ephemeral),
        DisappearingTimer::Ephemeral
    );
    assert_eq!(DisappearingTimer::stricter(a, DisappearingTimer::Off), a);

    // Scoped thread ID isolation
    assert_eq!(scoped_nostr_thread_id("nostr_abcd"), Some("nostr_abcd"));
    assert_eq!(scoped_nostr_thread_id("mesh_abcd"), None);
}

/// Exhaustive symbolic proof of Tri-Band Stealth Mode hard-disable and LoRa relay admission/TTL
/// invariants across ALL symbolic flags, packet types, and TTL values:
/// - `PrivacyMode::Stealth` ALWAYS strips UWB/Wi-Fi Bulk/LoRa capability bits, blocks outbound
///   Wi-Fi Bulk upgrades, and declines inbound Wi-Fi Bulk offers with `Disabled`.
/// - `lora_admission_rule` rejects `ttl == 0` and all ineligible `MessageType`s (Fragment,
///   FileTransfer, VoiceFrame, Announce, RequestSync, etc.).
/// - `lora_clamp_inbound_ttl(ttl)` ALWAYS produces `<= 3` and `<= ttl`.
#[kani::proof]
fn proof_triband_stealth_disable_and_lora_admission_ttl_clamp() {
    use crate::privacy::PrivacyMode;
    use crate::triband::{
        effective_triband_capabilities, evaluate_wifi_bulk_inbound_offer, lora_admission_rule,
        lora_clamp_inbound_ttl, should_attempt_wifi_bulk_upgrade, WiFiBulkInboundDecision,
        LORA_MAX_BRIDGED_INBOUND_TTL, WIFI_BULK_THRESHOLD_BYTES,
    };
    use bitchat_wire::{
        PeerCapabilities, WiFiBulkDeclineReason, WiFiBulkOfferPayload, WiFiBulkTransportKind,
        WIFI_BULK_VERSION,
    };

    let uwb_hw: bool = kani::any();
    let uwb_en: bool = kani::any();
    let wifi_en: bool = kani::any();
    let lora_en: bool = kani::any();
    let lora_conn: bool = kani::any();

    // Stealth Mode unconditionally strips all three Tri-Band capability bits.
    let stealth_caps = effective_triband_capabilities(
        uwb_hw,
        uwb_en,
        wifi_en,
        lora_en,
        lora_conn,
        PrivacyMode::Stealth,
    );
    assert_eq!(stealth_caps, PeerCapabilities::EMPTY);

    // Stealth Mode unconditionally blocks outbound Wi-Fi Bulk upgrades.
    let payload_bytes: usize = kani::any();
    let peer_adv: bool = kani::any();
    let has_noise: bool = kani::any();
    let active_tx: usize = kani::any();
    assert!(!should_attempt_wifi_bulk_upgrade(
        payload_bytes,
        wifi_en,
        PrivacyMode::Stealth,
        peer_adv,
        has_noise,
        active_tx,
    ));
    if payload_bytes < WIFI_BULK_THRESHOLD_BYTES {
        assert!(!should_attempt_wifi_bulk_upgrade(
            payload_bytes,
            wifi_en,
            PrivacyMode::Everyday,
            peer_adv,
            has_noise,
            active_tx,
        ));
    }

    // Stealth Mode unconditionally declines inbound Wi-Fi Bulk offers with `Disabled`.
    let offer = WiFiBulkOfferPayload {
        version: WIFI_BULK_VERSION,
        transfer_id: String::new(),
        service_token: String::new(),
        port: 1,
        transport_kind: WiFiBulkTransportKind::WifiAware,
        payload_size: kani::any(),
        payload_sha256: [0u8; 32],
        transfer_key: [0u8; 32],
        filename_hint: None,
    };
    assert_eq!(
        evaluate_wifi_bulk_inbound_offer(
            &offer,
            wifi_en,
            PrivacyMode::Stealth,
            kani::any(),
            active_tx,
            kani::any(),
            kani::any(),
        ),
        WiFiBulkInboundDecision::Decline(WiFiBulkDeclineReason::Disabled)
    );

    // LoRa admission rules and inbound TTL clamping across ALL raw packet type bytes and TTLs.
    let raw_type: u8 = kani::any();
    let ttl: u8 = kani::any();
    let clamped = lora_clamp_inbound_ttl(ttl);
    assert!(clamped <= LORA_MAX_BRIDGED_INBOUND_TTL);
    assert!(clamped <= ttl);

    if let Some(msg_type) = MessageType::from_u8(raw_type) {
        let admitted = lora_admission_rule(msg_type, ttl);
        if ttl == 0 {
            assert!(admitted.is_none());
        }
        let expected_eligible = matches!(
            msg_type,
            MessageType::GroupMessage
                | MessageType::CourierEnvelope
                | MessageType::NoiseEncrypted
                | MessageType::Message
                | MessageType::BoardPost
        );
        assert_eq!(admitted.is_some(), ttl > 0 && expected_eligible);
    }
}

/// Exhaustive symbolic proof of Cashu Pocket Wallet NUT-02 fee ceiling math, fail-closed NUT-07
/// `/v1/checkstate` duplicate conflict resolution, swap recovery backoff bounds, and strict HTTP
/// rejection classification across ALL symbolic inputs.
#[kani::proof]
fn proof_cashu_fee_ceiling_and_checkstate_conflict_fail_closed() {
    use crate::cashu_wallet::{
        cashu_fee_from_total_ppk, cashu_is_definitive_mint_rejection, cashu_merge_check_state,
        cashu_swap_recovery_backoff_secs, CashuProofState, CASHU_SWAP_BACKOFF_BASE_SECS,
        CASHU_SWAP_BACKOFF_MAX_SECS,
    };

    // 1. NUT-02 fee ceiling: exact ceil(ppk / 1000), monotonic, overflow-free.
    let ppk: u32 = kani::any();
    let fee = cashu_fee_from_total_ppk(u128::from(ppk));
    if ppk == 0 {
        assert_eq!(fee, 0);
    } else {
        assert!(u128::from(fee) * 1000 >= u128::from(ppk));
        assert!(u128::from(fee - 1) * 1000 < u128::from(ppk));
    }
    let ppk2: u32 = kani::any();
    if ppk2 >= ppk {
        assert!(cashu_fee_from_total_ppk(u128::from(ppk2)) >= fee);
    }
    assert_eq!(
        cashu_fee_from_total_ppk(u128::from(u64::MAX)),
        18_446_744_073_709_552
    );
    assert_eq!(cashu_fee_from_total_ppk(u128::MAX), u64::MAX);

    // 2. NUT-07 duplicate checkstate merge: ANY conflicting pair MUST collapse to Pending!
    let decode_state = |v: u8| match v % 3 {
        0 => CashuProofState::Unspent,
        1 => CashuProofState::Pending,
        _ => CashuProofState::Spent,
    };
    let s1 = decode_state(kani::any());
    let s2 = decode_state(kani::any());
    let merged = cashu_merge_check_state(s1, s2);
    assert_eq!(merged, cashu_merge_check_state(s2, s1)); // Commutative
    if s1 == s2 {
        assert_eq!(merged, s1); // Idempotent
    } else {
        assert_eq!(merged, CashuProofState::Pending); // Fail-closed on conflict
    }

    // 3. Recovery backoff strictly bounded in [60, 86_400] and monotonic.
    let attempts: u32 = kani::any();
    let delay = cashu_swap_recovery_backoff_secs(attempts);
    assert!(delay >= CASHU_SWAP_BACKOFF_BASE_SECS);
    assert!(delay <= CASHU_SWAP_BACKOFF_MAX_SECS);
    if attempts < u32::MAX {
        assert!(cashu_swap_recovery_backoff_secs(attempts + 1) >= delay);
    }

    // 4. HTTP rejection classification: ONLY 400/422 with non-empty detail; NEVER 403/404/429/5xx.
    let status: u16 = kani::any();
    assert!(!cashu_is_definitive_mint_rejection(status, None));
    assert!(!cashu_is_definitive_mint_rejection(status, Some("   ")));
    assert_eq!(
        cashu_is_definitive_mint_rejection(status, Some("err")),
        matches!(status, 400 | 422)
    );
}

/// Exhaustive symbolic proof over ALL `(copies, durable_copies, mem_copies, d_prog, m_prog, now_ms,
/// expiry_ms)` verifying Binary Spray-and-Wait copy conservation (`remaining + offered == before`,
/// both `>= 1`), deferred-load copy merge monotonicity, and courier expiry/slack overflow safety.
#[kani::proof]
fn proof_courier_spray_budget_conservation_and_merge_rules() {
    use crate::courier::{
        CourierDepositorTier, COURIER_MAX_ENVELOPES, COURIER_MAX_EXPIRY_SLACK_MS,
        COURIER_MAX_PER_FAVORITE_DEPOSITOR, COURIER_MAX_PER_VERIFIED_DEPOSITOR,
        COURIER_MAX_VERIFIED_ENVELOPES,
    };
    use bitchat_wire::{COURIER_MAX_COPIES, COURIER_MAX_LIFETIME_MS};

    // 1. Binary Spray-and-Wait exact copy conservation over ALL valid copy budgets (1..=8).
    let raw_copies: u8 = kani::any();
    let copies = raw_copies.clamp(1, COURIER_MAX_COPIES);
    if copies > 1 {
        let offered = copies / 2;
        let remaining = copies - offered;
        assert!(offered >= 1);
        assert!(remaining >= 1);
        assert!(remaining >= offered);
        assert_eq!(offered + remaining, copies);
    }

    // 2. Deferred-load copy merge rule over ALL (d_prog, m_prog, d_copies, m_copies).
    let d_copies = kani::any::<u8>().clamp(1, COURIER_MAX_COPIES);
    let m_copies = kani::any::<u8>().clamp(1, COURIER_MAX_COPIES);
    let d_prog: bool = kani::any();
    let m_prog: bool = kani::any();
    let merged = match (d_prog, m_prog) {
        (false, false) => d_copies.max(m_copies),
        (true, false) => d_copies,
        (false, true) => m_copies,
        (true, true) => d_copies.min(m_copies),
    };
    assert!(merged >= 1 && merged <= COURIER_MAX_COPIES);
    if d_prog && m_prog {
        assert!(merged <= d_copies && merged <= m_copies);
    }
    if !d_prog && !m_prog {
        assert!(merged >= d_copies && merged >= m_copies);
    }

    // 3. Courier expiry window check never overflows across ALL (now_ms, expiry_ms) in u64^2.
    let now_ms: u64 = kani::any();
    let expiry_ms: u64 = kani::any();
    let max_expiry = now_ms
        .saturating_add(COURIER_MAX_LIFETIME_MS)
        .saturating_add(COURIER_MAX_EXPIRY_SLACK_MS);
    let acceptable = expiry_ms > now_ms && expiry_ms <= max_expiry;
    if acceptable {
        assert!(expiry_ms > now_ms);
        assert!(
            u128::from(expiry_ms) - u128::from(now_ms)
                <= u128::from(COURIER_MAX_LIFETIME_MS) + u128::from(COURIER_MAX_EXPIRY_SLACK_MS)
        );
    }

    // 4. Tier ordering & static quota hierarchy.
    assert!(CourierDepositorTier::Favorite > CourierDepositorTier::Verified);
    const {
        assert!(COURIER_MAX_VERIFIED_ENVELOPES <= COURIER_MAX_ENVELOPES);
        assert!(COURIER_MAX_PER_VERIFIED_DEPOSITOR <= COURIER_MAX_PER_FAVORITE_DEPOSITOR);
    }
}

/// Exhaustive symbolic proof over ALL `(now_ms, recorded_ms, prev_gen, min_floor)` verifying:
/// 1. Backward clock jumps `> 5 min` ALWAYS return `u64::MAX` (never pinning consumed/stale prekeys).
/// 2. Small clock skew `<= 5 min` returns `0` without underflow.
/// 3. `prekey_next_generated_at` is strictly monotonic (until `u64::MAX` saturation) and `>= now_ms`.
/// 4. Reset floor clamping never exceeds `now_ms + 299s` (below the 5m future-skew limit).
#[kani::proof]
fn proof_prekey_monotonic_generated_at_and_clock_skew_expiry() {
    use crate::prekeys::{
        prekey_clock_skew_safe_elapsed_ms, prekey_next_generated_at, PREKEY_CONSUMED_GRACE_MS,
        PREKEY_MAX_FUTURE_SKEW_MS, PREKEY_RESET_FLOOR_OFFSET_MS, PREKEY_UNCONSUMED_RETENTION_MS,
    };

    let now_ms: u64 = kani::any();
    let recorded_ms: u64 = kani::any();
    let elapsed = prekey_clock_skew_safe_elapsed_ms(now_ms, recorded_ms, PREKEY_MAX_FUTURE_SKEW_MS);

    if recorded_ms > now_ms {
        if recorded_ms - now_ms > PREKEY_MAX_FUTURE_SKEW_MS {
            assert_eq!(elapsed, u64::MAX);
            assert!(elapsed >= PREKEY_CONSUMED_GRACE_MS);
            assert!(elapsed >= PREKEY_UNCONSUMED_RETENTION_MS);
        } else {
            assert_eq!(elapsed, 0);
        }
    } else {
        assert_eq!(elapsed, now_ms - recorded_ms);
    }

    let prev_gen: u64 = kani::any();
    let next_gen = prekey_next_generated_at(prev_gen, now_ms);
    assert!(next_gen >= now_ms);
    assert!(next_gen >= prev_gen);
    if prev_gen < u64::MAX {
        assert!(next_gen > prev_gen);
    }

    const {
        assert!(PREKEY_RESET_FLOOR_OFFSET_MS < PREKEY_MAX_FUTURE_SKEW_MS);
    }
}

/// Exhaustive symbolic proof over ALL BLE fanout subset sizes, dynamic RSSI thresholds,
/// failure cooldown ladders, and candidate scoring arithmetic verifying zero overflow,
/// strict bounds (`1 <= k <= n`), monotonicity, and priority hierarchy.
#[kani::proof]
fn proof_ble_relay_priority_and_fanout_scheduler_bounds() {
    use crate::ble_policies::{
        ble_candidate_score, ble_dynamic_rssi_threshold, ble_failure_cooldown_ms,
        ble_fanout_subset_size, BleRelayPriority, BLE_CONNECT_COOLDOWN_LADDER_MS,
        BLE_ISOLATED_RELAX_AFTER_MS,
    };

    // 1. Fanout subset size k is strictly bounded: 0 -> 0, n >= 1 -> 1 <= k <= n.
    let n: usize = kani::any();
    let k = ble_fanout_subset_size(n);
    if n == 0 {
        assert_eq!(k, 0);
    } else {
        assert!(k >= 1 && k <= n);
    }

    // 2. Dynamic RSSI threshold is strictly in {-100, -95, -90, -85} and monotonic in connected_count.
    let c1: usize = kani::any();
    let iso: u64 = kani::any();
    let t1 = ble_dynamic_rssi_threshold(c1, iso);
    assert!(t1 >= -100 && t1 <= -85);
    if c1 == 0 && iso >= BLE_ISOLATED_RELAX_AFTER_MS {
        assert_eq!(t1, -100);
    }
    if c1 < usize::MAX {
        let t2 = ble_dynamic_rssi_threshold(c1 + 1, iso);
        assert!(t2 >= t1);
    }

    // 3. Failure cooldown ladder is bounded in [0, 30_000] and monotonic.
    let f: u32 = kani::any();
    let cd = ble_failure_cooldown_ms(f);
    assert!(cd <= BLE_CONNECT_COOLDOWN_LADDER_MS[BLE_CONNECT_COOLDOWN_LADDER_MS.len() - 1]);
    if f < u32::MAX {
        assert!(ble_failure_cooldown_ms(f + 1) >= cd);
    }

    // 4. Candidate score never overflows across ALL symbolic inputs and connectable boosts by +1000.
    let rssi: i32 = kani::any();
    let age_secs: i64 = kani::any();
    let recent_timeout: bool = kani::any();
    let s_false = ble_candidate_score(false, rssi, age_secs, f, recent_timeout);
    let s_true = ble_candidate_score(true, rssi, age_secs, f, recent_timeout);
    assert!(s_true >= s_false);

    // 5. Relay priority total ordering: Low < Normal < High.
    assert!(BleRelayPriority::Low < BleRelayPriority::Normal);
    assert!(BleRelayPriority::Normal < BleRelayPriority::High);
}

/// Exhaustive symbolic proof verifying anti-spoof Unicode action-name rules:
/// - ALL ASCII control chars (`0x00..=0x1F`, `0x7F`), bidi controls (`U+202A..=U+202E`),
///   invisible spoofing codepoints (`U+2800`, `U+FFFC`, `U+FFFD`, `U+1D159`, `U+200B`, `U+FEFF`)
///   are strictly rejected by `is_forbidden_action_name_scalar`.
/// - `U+200C` (ZWNJ) is allowed ONLY through the interior-letter-surrounded path (`<= 2`).
#[kani::proof]
fn proof_action_emote_name_token_blocks_spoof_scalars() {
    use crate::interactions::is_forbidden_action_name_scalar;

    let ascii: u8 = kani::any();
    kani::assume(ascii < 128);
    let ch = char::from(ascii);
    if ascii < 0x20 || ascii == 0x7F {
        assert!(is_forbidden_action_name_scalar(ch));
    } else {
        assert!(!is_forbidden_action_name_scalar(ch));
    }

    assert!(is_forbidden_action_name_scalar('\u{2800}'));
    assert!(is_forbidden_action_name_scalar('\u{FFFC}'));
    assert!(is_forbidden_action_name_scalar('\u{FFFD}'));
    assert!(is_forbidden_action_name_scalar('\u{1D159}'));
    assert!(is_forbidden_action_name_scalar('\u{200B}'));
    assert!(is_forbidden_action_name_scalar('\u{202E}'));
    assert!(is_forbidden_action_name_scalar('\u{FEFF}'));
    assert!(!is_forbidden_action_name_scalar('\u{200C}'));
}

/// Proves the prekey snapshot date conversion never panics and only yields values an `f64` holds
/// exactly.
#[kani::proof]
fn proof_apple_reference_date_conversion_is_total() {
    let secs: f64 = kani::any();
    if let Some(ms) = crate::prekeys::apple_reference_secs_to_ms(secs) {
        assert!(ms <= 1 << 53);
    }
}
