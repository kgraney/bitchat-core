//! Group delivery queues, crew radar, Bluetooth scheduling limits and the extra radio bands.

use bitchat_protocol::ble_policies::*;
use bitchat_protocol::groups_delivery::*;
use bitchat_protocol::triband::*;
use bitchat_protocol::PrivacyMode;
use bitchat_wire::{
    BitchatPacket, CrewCheckInPayload, CrewCheckInStatus, CrewLocationBeacon, GroupMember,
    LoRaRadioProtocol, LoRaRegionPreset, MessageType, WiFiBulkDeclineReason, WiFiBulkOfferPayload,
    WiFiBulkTransportKind,
};

fn entry(group: &str, id: &str, epoch: u32, at: u64, waiting: &[&str]) -> GroupOutboxEntry {
    GroupOutboxEntry {
        conversation_id: group.into(),
        message_id: id.into(),
        epoch,
        payload: vec![1; 10],
        waiting: waiting
            .iter()
            .map(|f| OutboxWaitingMember {
                fingerprint: f.to_string(),
                failed_attempts: 0,
            })
            .collect(),
        sent_over_mesh: false,
        confirmed_by_relay: false,
        created_at_ms: at,
    }
}

fn spec(group: &str, epoch: u32, members: &[&str]) -> GroupOutboxPruneSpec {
    GroupOutboxPruneSpec {
        conversation_id: group.into(),
        epoch,
        member_fingerprints: members.iter().map(|m| m.to_string()).collect(),
    }
}

#[test]
fn queued_group_messages_are_dropped_with_their_group_epoch_or_members() {
    let day = GROUP_OUTBOX_MAX_AGE_MS;
    let mut q = GroupOutboxQueue::new();
    for e in [
        entry("g", "ok", 2, day, &["a", "left"]),
        entry("g", "old-epoch", 1, day, &["a"]),
        entry("g", "nobody", 2, day, &["left"]),
        entry("g", "old", 2, 0, &["a"]),
        entry("deleted", "m", 1, day, &["a"]),
    ] {
        assert!(q.add(e).is_empty());
    }
    let dropped = q.prune(day + 1, &[spec("g", 2, &["a"])]);
    assert_eq!(dropped.len(), 4);
    assert_eq!(q.entries().len(), 1);
    assert_eq!(q.entries()[0].waiting.len(), 1);
    assert!(q.prune(day + 1, &[spec("g", 2, &["a"])]).is_empty());

    assert!(!q.mark_sent_over_mesh(&[]));
    let id = [("g".to_string(), "ok".to_string())];
    assert!(q.entries()[0].is_undelivered());
    assert!(q.mark_sent_over_mesh(&id) && !q.mark_sent_over_mesh(&id));
    assert!(!q.entries()[0].is_undelivered());
    q.prepend_restored(vec![
        entry("g", "ok", 2, day, &["a"]),
        entry("g", "earlier", 2, day, &["a"]),
    ]);
    assert_eq!(q.entries().len(), 2);
    assert_eq!(q.entries()[0].message_id, "earlier");
    assert_eq!(q.remove_group("g").len(), 2);

    for i in 0..101 {
        q.add(entry("g", &format!("m{i}"), 1, 1, &["a"]));
    }
    assert_eq!(q.entries().len(), GROUP_OUTBOX_MAX_PER_GROUP);
    assert!(q.find("g", "m0").is_none());
    let mut big = entry("g2", "big", 1, 1, &["a"]);
    big.payload = vec![0; GROUP_OUTBOX_MAX_TOTAL_BYTES + 1];
    assert_eq!(q.add(big).len(), 100);
    q.clear();
}

#[test]
fn relay_results_finish_a_member_after_success_or_too_many_failures() {
    let mut q = GroupOutboxQueue::new();
    q.add(entry("g", "m", 1, 1, &["a", "b"]));
    assert!(q.record_relay_result("g", "none", "a", true).is_none());
    let same = q.record_relay_result("g", "m", "stranger", true).unwrap();
    assert!(!same.updated.confirmed_by_relay);
    for _ in 1..GROUP_OUTBOX_MAX_ATTEMPTS {
        let r = q.record_relay_result("g", "m", "a", false).unwrap();
        assert_eq!(r.updated.waiting.len(), 2);
    }
    let r = q.record_relay_result("g", "m", "a", false).unwrap();
    assert_eq!(r.updated.waiting.len(), 1);
    let r = q.record_relay_result("g", "m", "b", true).unwrap();
    assert!(r.removed_from_queue && r.updated.confirmed_by_relay);
}

#[test]
fn messages_wait_for_an_invite_or_key_and_key_requests_cool_down() {
    let mut b = GroupInboxBuffer::new();
    assert!(b.enqueue_awaiting_invite("g".into(), 1, vec![1], 0));
    assert!(!b.enqueue_awaiting_invite("g".into(), 1, vec![1], 0));
    assert!(!b.enqueue_awaiting_invite("g".into(), 1, vec![0; 70_000], 0));
    assert!(b.enqueue_awaiting_invite("g".into(), 2, vec![2], 0));
    assert!(b.enqueue_awaiting_key("g".into(), 3, vec![3], 0).is_some());
    let plan = b.on_state_accepted("g", 1, 10);
    assert_eq!(plan.ready_payloads, vec![vec![1]]);
    assert_eq!(b.pending_epochs_for_reconnect(10)[0].newest_epoch, 3);
    let due = b.pop_due_key_retries(plan.next_retry_at_ms.unwrap());
    assert_eq!(due.due.len(), 1);
    // The waiting messages expire, and with them the retries.
    let late = b.pop_due_key_retries(GROUP_INBOX_WAIT_MS * 10);
    assert!(late.due.is_empty() && late.next_retry_at_ms.is_none());

    assert!(b.can_request_key_sync("g", "admin", 5_000, false));
    b.mark_key_sync_requested("g".into(), "admin".into(), 5_000);
    assert!(!b.can_request_key_sync("g", "admin", 5_001, false));
    assert!(b.can_request_key_sync("g", "admin", 5_001, true));
    assert!(b.can_request_key_sync("g", "admin", 4_000, false));
    let done = 5_000 + GROUP_INBOX_KEY_SYNC_COOLDOWN_MS;
    assert!(b.can_request_key_sync("g", "admin", done, false));

    assert!(b.record_textless_check_in("g".into(), "m".into()));
    assert!(!b.record_textless_check_in("g".into(), "m".into()));
    b.remove_group("g");
    assert!(b.record_textless_check_in("g".into(), "m".into()));
    for i in 0..GROUP_INBOX_MAX_SEEN_TEXTLESS_CHECK_INS {
        assert!(b.record_textless_check_in("g".into(), format!("n{i}")));
    }
    assert!(b.record_textless_check_in("g".into(), "m".into()));
    b.clear();
    assert!(b.next_retry_at_ms().is_none());
}

#[test]
fn a_removed_group_leaves_nothing_in_the_key_tracker() {
    let to = GroupKeyRecipient {
        conversation_id: "g".into(),
        fingerprint: "a".into(),
    };
    let attempt = GroupKeyAttempt {
        epoch: 1,
        key: [1; 32],
        kind: PendingKeyDeliveryKind::Invite,
        destination: "npub".into(),
    };
    let member = GroupMember {
        fingerprint: "a".into(),
        signing_key: [2; 32],
        nickname: "ann".into(),
        nostr_pubkey_hex: None,
    };
    let mut t = GroupKeyDeliveryTracker::new();
    let gen = t.begin_attempt(to.clone(), attempt.clone(), 0).unwrap();
    assert!(t.begin_attempt(to.clone(), attempt.clone(), 0).is_none());
    assert_eq!(
        t.complete_attempt(&to, gen + 1, &attempt, true, true, true, 0),
        KeyAttemptOutcome::Ignored
    );
    let failed = t.complete_attempt(&to, gen, &attempt, false, true, true, 0);
    assert!(matches!(
        failed,
        KeyAttemptOutcome::Failed { failures: 1, .. }
    ));
    assert_eq!(
        t.next_retry_at_ms(),
        Some(GROUP_KEY_DELIVERY_FIRST_RETRY_MS)
    );
    assert!(matches!(
        t.can_begin_attempt(&to, &attempt, 1),
        KeyAttemptGate::Deferred { .. }
    ));
    assert!(t.may_replay_on_reconnect("g".into(), "a".into(), 0));
    assert!(!t.may_replay_on_reconnect("g".into(), "a".into(), 1));
    assert!(t.may_answer_key_sync("g".into(), "a".into(), 5, 5));
    assert!(!t.may_answer_key_sync("g".into(), "a".into(), 5, 6));
    t.remember_removal(to.clone(), member.clone());
    assert_eq!(t.lookup_removed(&to), Some(member.clone()));
    t.remove_group("g");
    assert!(t.lookup_removed(&to).is_none() && t.next_retry_at_ms().is_none());
    assert!(t.may_replay_on_reconnect("g".into(), "a".into(), 1));
    assert!(t.may_answer_key_sync("g".into(), "a".into(), 5, 6));
    t.remember_removal(to.clone(), member);
    assert!(t.forget_removed(&to) && !t.forget_removed(&to));

    let gen = t.begin_attempt(to.clone(), attempt.clone(), 0).unwrap();
    assert_eq!(
        t.complete_attempt(&to, gen, &attempt, false, true, false, 0),
        KeyAttemptOutcome::DisconnectedKeptPending
    );
    let gen = t.begin_attempt(to.clone(), attempt.clone(), 0).unwrap();
    assert_eq!(
        t.complete_attempt(&to, gen, &attempt, true, false, true, 0),
        KeyAttemptOutcome::StaleCleared
    );
    assert_eq!(t.on_relay_disconnected(), gen + 1);
    t.on_pending_cleared(&to);
    t.clear();
}

fn beacon(ttl_seconds: u16) -> CrewLocationBeacon {
    CrewLocationBeacon {
        latitude_microdegrees: 1,
        longitude_microdegrees: 2,
        accuracy_meters: 5,
        heading_degrees: None,
        battery_percent: Some(40),
        ttl_seconds,
    }
}

fn sample(peer: &str, at: i64) -> CrewUwbSample {
    CrewUwbSample {
        peer_id_short: peer.into(),
        distance_meters: 2.0,
        direction: Some(CrewUwbDirection { x: 1.0, z: 0.0 }),
        timestamp_ms: at,
    }
}

#[test]
fn crew_pins_expire_and_leave_with_their_member() {
    let mut r = CrewRadarState::new();
    let check_in = CrewCheckInPayload {
        status: CrewCheckInStatus::Safe,
        battery_percent: Some(90),
    };
    let put = |r: &mut CrewRadarState, g: &str, f: &str, loc, ci, at| {
        r.record(g.into(), f.into(), format!("{f}@{at}"), loc, ci, at, 1_000)
    };
    assert!(!put(&mut r, "g", "a", None, None, 1_000));
    assert!(put(&mut r, "g", "a", Some(beacon(60)), None, 900));
    assert!(put(&mut r, "g", "a", None, Some(check_in), 800));
    assert!(!put(&mut r, "g", "a", Some(beacon(60)), None, 700));
    assert!(put(&mut r, "g", "b", None, Some(check_in), 1_000));
    assert!(put(&mut r, "f", "c", Some(beacon(30)), None, 1_000));
    let all = r.all_pins();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].conversation_id, "f");
    let group = r.pins_for_group("g");
    assert_eq!(group[0].fingerprint, "b");
    // The older check-in was added without taking over the newer name.
    assert_eq!(group[1].nickname, "a@900");
    assert_eq!(group[1].battery_percent(), Some(40));
    assert_eq!(group[0].battery_percent(), Some(90));
    assert_eq!(r.next_expiry_ms(), Some(31_000));
    assert!(r.prune_expired(31_000) && !r.prune_expired(31_000));
    assert!(r.pins_for_group("f").is_empty());
    assert!(r.prune_expired(60_900));
    assert!(r.pins_for_group("g")[1].location.is_none());
    assert!(!r.retain_members("none", &[]));
    assert!(r.retain_members("g", &["b".into()]));
    assert!(!r.retain_members("g", &["b".into()]));
    assert!(r.retain_members("g", &[]) && r.all_pins().is_empty());

    assert!(!r.record_uwb_sample(String::new(), sample("p1", 0), 1));
    assert!(r.record_uwb_sample("a".into(), sample("p1", 0), 1));
    assert!(r.record_uwb_sample("b".into(), sample("P2", 0), 1));
    assert!(r.active_uwb_sample("a", 1).is_some());
    assert_eq!(r.next_expiry_ms(), Some(CREW_UWB_SAMPLE_TTL_MS));
    assert!(!r.remove_uwb_sample(None, None));
    assert!(r.remove_uwb_sample(Some("a"), None) && r.remove_uwb_sample(None, Some("p2")));
    r.record_uwb_sample("a".into(), sample("p1", 0), 1);
    assert!(r.record_uwb_sample("a".into(), sample("p1", 0), CREW_UWB_SAMPLE_TTL_MS));
    r.clear_uwb_samples();

    let share = r.start_sharing("g".into(), CrewShareDuration::OneHour, 0);
    assert_eq!(share.until_ms, Some(CREW_SHARE_ONE_HOUR_MS));
    r.start_sharing("h".into(), CrewShareDuration::UntilStopped, 0);
    assert!(r.is_sharing("g", 0) && !r.is_sharing("g", CREW_SHARE_ONE_HOUR_MS));
    assert_eq!(r.active_shares().len(), 2);
    assert!(r.end_expired_shares(CREW_SHARE_ONE_HOUR_MS));
    assert!(r.stop_sharing("h") && !r.stop_all_sharing());
    r.start_sharing("h".into(), CrewShareDuration::EightHours, 0);
    assert!(r.remove_group("h") && !r.remove_group("h"));
    r.start_sharing("h".into(), CrewShareDuration::ThreeHours, 0);
    assert!(r.stop_all_sharing());
    r.wipe();

    let mut t = GroupMeshResendTracker::new();
    let c = GroupMeshResendCandidate {
        conversation_id: "g".into(),
        message_id: "m".into(),
        created_at_ms: 0,
    };
    let list = std::slice::from_ref(&c);
    assert_eq!(t.select_reconnect_resends(list, 1).len(), 1);
    assert!(t.select_reconnect_resends(list, 2).is_empty());
    t.remove_group("g");
    assert_eq!(t.select_reconnect_resends(list, 2).len(), 1);
    t.clear();
    let too_old = GROUP_MESH_RESEND_WINDOW_MS + 1;
    assert!(t.select_reconnect_resends(list, too_old).is_empty());
}

fn packet(kind: MessageType, n: u64, len: usize) -> BitchatPacket {
    BitchatPacket {
        version: 1,
        packet_type: kind.as_u8(),
        sender_id: vec![1; 8],
        recipient_id: None,
        timestamp: 1_000 + n,
        payload: vec![n as u8; len],
        signature: None,
        ttl: 7,
        route: None,
        is_rsr: false,
        wire_payload: None,
    }
}

fn link(id: &str, peer: Option<&str>, peripheral: bool) -> BleLinkTarget {
    BleLinkTarget {
        link_id: id.into(),
        peer_id: peer.map(str::to_string),
        is_peripheral: peripheral,
        is_writable: true,
    }
}

#[test]
fn bluetooth_fanout_sends_once_per_peer_and_never_back() {
    let links = [
        link("l1", Some("aa"), false),
        link("l2", Some("AA"), true),
        link("l3", None, true),
    ];
    let pick = |to, exclude, preferred| {
        select_ble_fanout_targets(&links, MessageType::Announce, "m", to, exclude, preferred)
    };
    assert_eq!(pick(None, None, None), vec!["l2", "l3"]);
    assert_eq!(pick(None, None, Some("l1")), vec!["l1", "l3"]);
    assert_eq!(pick(None, Some("l2"), None), vec!["l1", "l3"]);
    assert_eq!(pick(Some("aa"), None, None), vec!["l2"]);
    assert_eq!(pick(Some("aa"), None, Some("l1")), vec!["l1"]);
    assert_eq!(pick(Some("aa"), Some("l2"), None), vec!["l1"]);
    let only = [link("l1", Some("aa"), true)];
    let back = select_ble_fanout_targets(
        &only,
        MessageType::Message,
        "m",
        Some("aa"),
        Some("l1"),
        None,
    );
    assert!(back.is_empty());
    let many: Vec<_> = (0..20)
        .map(|i| link(&format!("l{i:02}"), None, true))
        .collect();
    let some = select_ble_fanout_targets(&many, MessageType::Message, "m", None, None, None);
    assert_eq!(some.len(), ble_fanout_subset_size(20));
    assert_eq!(
        (ble_fanout_subset_size(1), ble_fanout_subset_size(2)),
        (1, 2)
    );
}

#[test]
fn bluetooth_queues_drop_the_oldest_and_expire() {
    let mut q = BleNoiseSessionQueues::new();
    let msg = |i: u64| PendingBlePrivateMessage {
        message_id: format!("m{i}"),
        payload: vec![],
        queued_at_ms: i,
    };
    for i in 0..101 {
        q.enqueue_private_message("noise:AA", msg(i), i);
    }
    let out = q.drain_private_messages("aa", 200);
    assert_eq!((out.len(), out[0].message_id.as_str()), (100, "m1"));
    assert!(q.drain_private_messages("aa", 200).is_empty());
    q.enqueue_private_message("aa", msg(0), 0);
    q.enqueue_private_message("aa", msg(5), BLE_PENDING_PRIVATE_MSG_TTL_MS);
    let out = q.drain_private_messages("aa", BLE_PENDING_PRIVATE_MSG_TTL_MS + 1);
    assert_eq!(out.len(), 1);

    let typed = |kind: u8, transfer: Option<&str>| PendingBleTypedPayload {
        payload_type: kind,
        transfer_id: transfer.map(str::to_string),
        payload: vec![],
        queued_at_ms: 0,
    };
    q.enqueue_typed_payload("aa", typed(1, None));
    for _ in 0..BLE_PENDING_TYPED_PAYLOAD_CAP_PER_PEER {
        q.enqueue_typed_payload("aa", typed(2, Some("t")));
    }
    // Media is kept in preference to other payloads.
    assert!(q
        .drain_typed_payloads("aa")
        .iter()
        .all(|p| p.payload_type == 2));
    assert_eq!(q.discard_nostr_route_exchanges("aa"), 0);
    assert_eq!(q.remove_triband_payloads("aa"), 0);
    for kind in [0x22, 0x23, 0x24, 0x25, 1] {
        q.enqueue_typed_payload("aa", typed(kind, None));
    }
    assert_eq!(q.discard_nostr_route_exchanges("aa"), 1);
    assert_eq!(q.remove_triband_payloads("aa"), 3);
    q.clear_peer("aa");
    assert!(q.drain_typed_payloads("aa").is_empty());
    q.clear();

    let mut s = BleDirectedRelaySpool::with_limits(2, 100, 50);
    assert!(!s.enqueue("aa".into(), packet(MessageType::NoiseEncrypted, 0, 101), 0));
    let p = |n| packet(MessageType::NoiseEncrypted, n, 40);
    assert!(s.enqueue("AA".into(), p(1), 0) && !s.enqueue("AA".into(), p(1), 0));
    assert!(s.enqueue("bb".into(), p(2), 10) && s.enqueue("aa".into(), p(3), 20));
    assert_eq!((s.len(), s.total_bytes()), (2, 80));
    assert_eq!(s.drain_for_peer("aa", 30).len(), 1);
    assert_eq!(s.total_bytes(), 40);
    assert_eq!(s.prune_expired(60), 1);
    assert!(s.is_empty());
    s.clear();
}

#[test]
fn bluetooth_connects_to_the_best_candidate_and_backs_off_failures() {
    let cand = |id: &str, rssi, seen| BleConnectCandidate {
        peripheral_id: id.into(),
        rssi,
        connectable: true,
        last_seen_ms: seen,
    };
    let mut s = BleConnectionScheduler::new();
    for i in 0..105 {
        s.observe_candidate(cand(&format!("c{i:03}"), -60, i));
    }
    s.observe_candidate(cand("edge", -90, 0));
    assert_eq!(s.candidate_count(), BLE_MAX_CANDIDATES);
    // Only edge devices may take the last slot.
    let edge = s.pick_next_to_connect(5, 0, 0, 1_000);
    assert!(edge.is_none(), "too weak once well connected: {edge:?}");
    s.clear();
    s.observe_candidate(cand("near", -50, 0));
    s.observe_candidate(cand("far", -80, 0));
    s.observe_candidate(cand("hidden", -99, 0));
    s.record_failure("near", true, 0);
    assert_eq!(
        s.pick_next_to_connect(0, 0, 0, 100).unwrap().peripheral_id,
        "far"
    );
    assert!(s.pick_next_to_connect(0, 0, 0, 200).is_none());
    assert!(s.pick_next_to_connect(6, 0, 0, 5_000).is_none());
    assert_eq!(
        s.pick_next_to_connect(0, 0, 0, 5_000)
            .unwrap()
            .peripheral_id,
        "near"
    );
    assert!(s.pick_next_to_connect(0, 0, 0, 6_000).is_none());
    let lonely = BLE_ISOLATED_RELAX_AFTER_MS;
    assert_eq!(
        s.pick_next_to_connect(0, 0, lonely, 7_000)
            .unwrap()
            .peripheral_id,
        "hidden"
    );
    s.record_success("near");
    for i in 0..600 {
        s.record_failure(&format!("f{i}"), false, i);
    }
    let waits: Vec<u64> = (0..6).map(ble_failure_cooldown_ms).collect();
    assert_eq!(waits, vec![0, 2_000, 3_000, 15_000, 30_000, 30_000]);
}

#[test]
fn media_receipts_stay_bounded_and_deletions_win() {
    let mut s = BlePrivateMediaReceiptStore::new();
    let path = |i: usize| format!("files/incoming/f{i}");
    assert!(!s.record_accepted("m".into(), "../x".into(), 0));
    for i in 0..BLE_MEDIA_RECEIPT_MAX_ACCEPTED + 1 {
        assert!(s.record_accepted(format!("m{i:05}"), path(i), i as u64));
        if i == 7 {
            s.set_accepted_file_exists("m00007", false);
        }
    }
    // The one whose file is gone goes first.
    assert_eq!(s.accepted_count(), BLE_MEDIA_RECEIPT_MAX_ACCEPTED);
    assert_eq!(s.lookup("m00007"), MediaReceiptLookup::Unknown);
    assert_eq!(s.lookup("m00000"), MediaReceiptLookup::Accepted);
    for i in 0..BLE_MEDIA_RECEIPT_MAX_TOMBSTONES + 1 {
        assert!(s.mark_deleted(format!("d{i:05}"), vec![path(i)], i as u64));
        if i == 9 {
            s.confirm_path_unlinked("d00009", &path(9));
        }
    }
    assert_eq!(s.tombstone_count(), BLE_MEDIA_RECEIPT_MAX_TOMBSTONES);
    assert_eq!(s.lookup("d00009"), MediaReceiptLookup::Unknown);
    assert_eq!(s.lookup("d00000"), MediaReceiptLookup::Tombstoned);
    assert!(!s.record_accepted("d00000".into(), path(1), 0));
    assert_eq!(s.pending_unlink_items()[0].0, "d00000");
    s.quarantine_id("q".into());
    assert_eq!(s.lookup("q"), MediaReceiptLookup::Quarantined);
    s.mark_unavailable();
    assert!(s.is_unavailable() && s.lookup("q") == MediaReceiptLookup::Unavailable);
    assert!(!s.mark_deleted("m".into(), vec![], 0));
}

#[test]
fn wifi_offers_are_refused_for_policy_size_and_load() {
    let mut offer = WiFiBulkOfferPayload {
        version: 1,
        transfer_id: "t".into(),
        service_token: "s".into(),
        port: 1,
        transport_kind: WiFiBulkTransportKind::WifiAware,
        payload_size: 1_000,
        payload_sha256: [0; 32],
        transfer_key: [0; 32],
        filename_hint: None,
    };
    let ask = |o: &WiFiBulkOfferPayload, on, mode, trusted, active, inbound| {
        evaluate_wifi_bulk_inbound_offer(o, on, mode, trusted, active, inbound, 2_000)
    };
    use PrivacyMode::{Everyday, Stealth};
    use WiFiBulkDeclineReason as Why;
    let no = WiFiBulkInboundDecision::Decline;
    assert_eq!(
        ask(&offer, true, Everyday, true, 0, 0),
        WiFiBulkInboundDecision::Accept
    );
    assert_eq!(ask(&offer, true, Stealth, true, 0, 0), no(Why::Disabled));
    assert_eq!(ask(&offer, false, Everyday, true, 0, 0), no(Why::Disabled));
    assert_eq!(
        ask(&offer, true, Everyday, false, 0, 0),
        no(Why::RejectedByPolicy)
    );
    assert_eq!(ask(&offer, true, Everyday, true, 4, 0), no(Why::Busy));
    let full = WIFI_BULK_MAX_TOTAL_INBOUND_BYTES;
    assert_eq!(ask(&offer, true, Everyday, true, 0, full), no(Why::Busy));
    for size in [0, 2_001] {
        offer.payload_size = size;
        assert_eq!(
            ask(&offer, true, Everyday, true, 0, 0),
            no(Why::PayloadTooLarge)
        );
    }
    let big = WIFI_BULK_THRESHOLD_BYTES;
    assert!(should_attempt_wifi_bulk_upgrade(
        big, true, Everyday, true, true, 0
    ));
    for (size, on, mode, peer, session, active) in [
        (big - 1, true, Everyday, true, true, 0),
        (big, false, Everyday, true, true, 0),
        (big, true, Stealth, true, true, 0),
        (big, true, Everyday, false, true, 0),
        (big, true, Everyday, true, false, 0),
        (big, true, Everyday, true, true, 4),
    ] {
        assert!(!should_attempt_wifi_bulk_upgrade(
            size, on, mode, peer, session, active
        ));
    }
}

#[test]
fn a_radio_handshake_completes_only_for_its_own_request() {
    let mut h = MeshtasticSessionHandshake::new();
    assert!(!h.process_from_radio(&[]).should_continue_draining);
    assert!(!h.begin("radio".into(), 0).is_empty());
    assert!(h.is_awaiting_config());
    // Field 7 (config complete) with id 9, then id 1.
    let other = h.process_from_radio(&[0x38, 9]);
    assert!(other.should_continue_draining && other.completed_device_id.is_none());
    assert!(h.process_from_radio(&[0xFF]).should_continue_draining);
    assert!(h
        .process_from_radio(&[0x08, 1])
        .private_app_payload
        .is_none());
    let done = h.process_from_radio(&[0x38, 1]);
    assert_eq!(done.completed_device_id.as_deref(), Some("radio"));
    // A private app packet: port 256 with two bytes of payload.
    let data = [0x08, 0x80, 0x02, 0x12, 2, 7, 8];
    let mut mesh = vec![0x22, data.len() as u8];
    mesh.extend_from_slice(&data);
    let mut frame = vec![0x12, mesh.len() as u8];
    frame.extend_from_slice(&mesh);
    let got = h.process_from_radio(&frame);
    assert_eq!(got.private_app_payload, Some(vec![7, 8]));
    h.begin("radio".into(), 3);
    h.reset();
    assert!(!h.is_awaiting_config());
}

#[test]
fn nearby_checks_need_three_close_readings_and_a_matching_code() {
    let mut s = UwbProximitySession::new();
    s.begin_verification("p".into(), "fp".into(), [1; 16]);
    assert!(s.accepts_reply_nonce("p", &[1; 16]) && !s.accepts_reply_nonce("p", &[2; 16]));
    s.record_distance_sample("p", 0.1, 0);
    assert!(!s.on_token_exchanged("q", "12".into()));
    assert!(s.on_token_exchanged("p", "12".into()));
    for (d, at) in [
        (0.1, 0),
        (0.1, 10),
        (2.0, 20),
        (0.1, 30),
        (f32::NAN, 35),
        (0.1, 40),
    ] {
        s.record_distance_sample("p", d, at);
        s.record_distance_sample("q", d, at);
        assert!(matches!(s.state(), UwbVerificationState::Ranging { .. }));
    }
    s.record_distance_sample("p", 0.2, 50);
    assert!(s.confirm_sas("99").is_none());
    assert_eq!(s.confirm_sas("12"), Some(("p".into(), "fp".into())));
    s.begin_verification("p".into(), "fp".into(), [1; 16]);
    assert!(!s.accepts_reply_nonce("p", &[1; 16]));
    s.cancel_or_timeout(Some("timeout".into()));
    assert!(matches!(s.state(), UwbVerificationState::Failed { .. }));
    s.cancel_or_timeout(None);
    assert_eq!(*s.state(), UwbVerificationState::Idle);
    assert!(s.should_publish_crew_sample("p", 0) && !s.should_publish_crew_sample("p", 99));
    assert!(UwbProximitySession::is_sample_fresh(0, UWB_SAMPLE_TTL_MS));
    s.reset_for_panic();
    assert!(s.should_publish_crew_sample("p", 1));
}

#[test]
fn the_long_range_queue_prefers_urgent_traffic_and_carries_packets_across() {
    let mut tx = LoRaRelayEngine::new(LoRaRegionPreset::ShortFast, LoRaRadioProtocol::Meshtastic);
    let mut quiet = packet(MessageType::Message, 0, 10);
    quiet.ttl = 0;
    assert!(!tx.enqueue_from_mesh(&quiet, 0));
    assert!(!tx.enqueue_from_mesh(&packet(MessageType::Announce, 0, 10), 0));
    // Too large for the air even after compression.
    let mut large = packet(MessageType::Message, 0, 0);
    let mut x = 1u32;
    large.payload = std::iter::repeat_with(|| {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (x >> 24) as u8
    })
    .take(20_000)
    .collect();
    assert!(!tx.enqueue_from_mesh(&large, 0));
    for n in 0..LORA_MAX_PENDING_OUTBOUND_PACKETS as u64 {
        assert!(tx.enqueue_from_mesh(&packet(MessageType::Message, n, 10), n));
    }
    assert!(!tx.enqueue_from_mesh(&packet(MessageType::Message, 3, 10), 50));
    assert!(!tx.enqueue_from_mesh(&packet(MessageType::Message, 99, 10), 50));
    let urgent = packet(MessageType::GroupMessage, 100, 10);
    assert!(tx.enqueue_from_mesh(&urgent, 50));
    assert_eq!(
        tx.pending_outbound_count(),
        LORA_MAX_PENDING_OUTBOUND_PACKETS
    );

    let mut rx = LoRaRelayEngine::new(LoRaRegionPreset::ShortFast, LoRaRadioProtocol::Meshtastic);
    assert!(rx.ingest_air_chunk(&[1, 2, 3], 0).is_none());
    let frames = tx.drain_due_frames(100);
    let got: Vec<_> = frames
        .iter()
        .filter_map(|f| rx.ingest_air_chunk(&f.chunk_bytes, 100))
        .collect();
    assert_eq!(got[0].payload, urgent.payload);
    assert_eq!(got[0].ttl, LORA_MAX_BRIDGED_INBOUND_TTL);
    assert_eq!(rx.packets_bridged_inbound(), got.len() as u64);
    assert!(tx.packets_bridged_outbound() > 0 && tx.airtime_utilization(100) > 0.0);
    assert!(rx.ingest_air_chunk(&frames[0].chunk_bytes, 101).is_none());
    // Refused by the full queue earlier, so it may still go out now that there is room.
    assert!(tx.enqueue_from_mesh(&packet(MessageType::Message, 99, 10), 101));
    tx.set_preset(LoRaRegionPreset::LongFast);
    tx.set_protocol(LoRaRadioProtocol::Meshtastic);
    tx.reset_for_panic();
    assert_eq!(
        (tx.pending_outbound_count(), tx.airtime_utilization(100)),
        (0, 0.0)
    );
}
