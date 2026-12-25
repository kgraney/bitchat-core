//! Gossip archive serving, expiry and restore, and the saved-history rules (timers, deletions,
//! merging and the move of old location threads).

use std::collections::{BTreeMap, HashMap};

use bitchat_protocol::{
    merge_history_snapshots, migrate_legacy_location_threads, prune_history_snapshot,
    DisappearingTimer, GossipSyncEngine, HistoryMessageRecord, HistoryPolicyState, HistorySnapshot,
    ScopedReadReceipt, SyncConfig, ThreadTombstone, HISTORICAL_ANNOUNCE_ORPHAN_GRACE_MS,
    PUBLIC_MESSAGE_MAX_AGE_MS, STALE_PEER_TIMEOUT_MS,
};
use bitchat_wire::{BitchatPacket, FragmentPayload, MessageType, RequestSyncPacket, SyncTypeFlags};

const NOW: u64 = 1_700_000_000_000;
const ME: [u8; 8] = [0xEE; 8];
const A: [u8; 8] = [1; 8];
const B: [u8; 8] = [2; 8];

fn packet(kind: MessageType, sender: [u8; 8], at: u64, payload: Vec<u8>) -> BitchatPacket {
    BitchatPacket {
        version: 1,
        packet_type: kind.as_u8(),
        sender_id: sender.to_vec(),
        recipient_id: None,
        timestamp: at,
        payload,
        signature: Some(vec![7; 64]),
        ttl: 3,
        route: None,
        is_rsr: false,
        wire_payload: None,
    }
}

fn message(sender: [u8; 8], at: u64, text: &str) -> BitchatPacket {
    packet(MessageType::Message, sender, at, text.into())
}

fn fragment(sender: [u8; 8], at: u64, stream: u8, index: u16) -> BitchatPacket {
    let frag = FragmentPayload {
        fragment_id: [stream; 8],
        index,
        total: 4,
        original_type: MessageType::FileTransfer.as_u8(),
        data: vec![index as u8; 20],
    };
    packet(MessageType::Fragment, sender, at, frag.encode().unwrap())
}

fn engine() -> GossipSyncEngine {
    GossipSyncEngine::new(ME, SyncConfig::default())
}

fn see(e: &mut GossipSyncEngine, p: BitchatPacket, now: u64) -> bool {
    e.on_public_packet_seen_at(p, now, now, None).accepted
}

fn all_types() -> SyncTypeFlags {
    [
        SyncTypeFlags::FRAGMENT,
        SyncTypeFlags::FILE_TRANSFER,
        SyncTypeFlags::BOARD_POST,
        SyncTypeFlags::PREKEY_BUNDLE,
        SyncTypeFlags::from_raw(
            1 << SyncTypeFlags::bit_index_for(MessageType::GroupMessage).unwrap(),
        ),
    ]
    .into_iter()
    .fold(SyncTypeFlags::PUBLIC_MESSAGES, SyncTypeFlags::union)
}

/// What `e` sends to `to` when `to` holds nothing yet.
fn served(e: &mut GossipSyncEngine, to: [u8; 8], now: u64) -> Vec<BitchatPacket> {
    let request = RequestSyncPacket {
        p: 7,
        m: 1,
        data: vec![],
        types: Some(all_types()),
        since_timestamp: None,
        fragment_id_filter: None,
    };
    e.plan_sync_response(to, &request, now, false, now).packets
}

fn kinds(packets: &[BitchatPacket]) -> Vec<u8> {
    let mut k: Vec<u8> = packets.iter().map(|p| p.packet_type).collect();
    k.sort_unstable();
    k
}

#[test]
fn every_public_kind_is_archived_and_served_as_a_direct_answer() {
    let mut e = engine();
    let kinds_seen = [
        packet(MessageType::Announce, A, NOW, vec![1]),
        message(A, NOW, "hi"),
        packet(MessageType::GroupMessage, A, NOW, vec![1, 0, 0]),
        fragment(A, NOW, 5, 0),
        packet(MessageType::FileTransfer, A, NOW, vec![2]),
        packet(MessageType::BoardPost, A, NOW, vec![3]),
    ];
    let mut expected: Vec<u8> = kinds_seen.iter().map(|p| p.packet_type).collect();
    expected.sort_unstable();
    for p in kinds_seen {
        assert!(see(&mut e, p.clone(), NOW), "{p:?}");
    }
    let mut directed = message(A, NOW, "private");
    directed.recipient_id = Some(B.to_vec());
    assert!(!see(&mut e, directed, NOW));
    assert!(!see(
        &mut e,
        message(A, NOW - PUBLIC_MESSAGE_MAX_AGE_MS - 1, "old"),
        NOW
    ));
    assert!(!see(
        &mut e,
        packet(MessageType::Fragment, A, NOW, vec![1]),
        NOW
    ));
    assert!(!see(
        &mut e,
        packet(MessageType::Ping, A, NOW, vec![1]),
        NOW
    ));
    assert!(!see(
        &mut e,
        packet(MessageType::Announce, A, NOW + 3_600_000, vec![1]),
        NOW
    ));

    let out = served(&mut e, B, NOW);
    assert_eq!(kinds(&out), expected);
    assert!(out.iter().all(|p| p.is_rsr && p.ttl == 0));
    assert!(served(&mut e, A, NOW).is_empty());
    assert!(e.has_fresh_media_candidates(NOW));

    // What a peer already has, by its own request, is not sent again.
    let mut peer = GossipSyncEngine::new(B, SyncConfig::default());
    for p in &out {
        see(&mut peer, p.clone(), NOW);
    }
    let snap = peer
        .build_gcs_request_payload(all_types(), 128, 400, 0.01, NOW)
        .unwrap();
    assert_eq!((snap.included_count, snap.since_timestamp), (6, None));
    assert!(snap.earliest_expiry_wall_ms > NOW);
    let request = RequestSyncPacket::decode(&snap.encoded_payload).unwrap();
    let plan = e.plan_sync_response(B, &request, NOW, true, NOW);
    assert!(plan.packets.is_empty(), "{:?}", plan.packets);

    // Everything ages out except board posts, which carry their own expiry.
    let later = NOW + PUBLIC_MESSAGE_MAX_AGE_MS + 1;
    let plan = e.plan_sync_response(B, &request, later, false, later);
    assert!(plan.messages_pruned && plan.other_pruned);
    assert!(
        peer.build_gcs_request_payload(all_types(), 128, 400, 0.01, later)
            .unwrap()
            .messages_pruned
    );
    e.clear();
    assert!(e.is_empty());
}

#[test]
fn a_full_filter_says_from_when_and_widens_for_a_split_file() {
    let mut e = engine();
    for i in 0..300u64 {
        assert!(see(&mut e, message(A, NOW - i, &format!("m{i}")), NOW) || i >= 128);
    }
    let snap = e
        .build_gcs_request_payload(SyncTypeFlags::PUBLIC_MESSAGES, 10, 400, 0.01, NOW)
        .unwrap();
    assert_eq!(snap.included_count, 10);
    assert!(snap.since_timestamp.is_some());

    let mut e = engine();
    for i in 0..500u16 {
        assert!(see(&mut e, fragment(A, NOW, (i / 4) as u8, i % 4), NOW));
    }
    let media = SyncTypeFlags::FRAGMENT.union(SyncTypeFlags::FILE_TRANSFER);
    let small = e
        .build_gcs_request_payload(media, 10, 100, 0.01, NOW)
        .unwrap();
    assert!(small.included_count > 100, "{}", small.included_count);
}

#[test]
fn too_many_requests_from_one_peer_are_refused_until_the_window_passes() {
    let mut e = engine();
    for _ in 0..8 {
        assert!(!e.is_peer_rate_limited(A, 1_000));
        assert!(e.try_consume_peer_response_quota(A, 1_000));
    }
    assert!(e.is_peer_rate_limited(A, 1_000));
    assert!(!e.try_consume_peer_response_quota(A, 1_000));
    assert!(e.try_consume_peer_response_quota(B, 1_000));
    assert!(!e.is_peer_rate_limited(A, 31_000));
    assert!(e.try_consume_peer_response_quota(A, 31_000));
}

#[test]
fn announcements_outlive_their_sender_only_while_messages_need_them() {
    let mut e = engine();
    assert!(see(&mut e, message(A, NOW, "hi"), NOW));
    assert!(see(
        &mut e,
        packet(MessageType::Announce, A, NOW, vec![1]),
        NOW
    ));
    assert!(see(
        &mut e,
        packet(MessageType::Announce, B, NOW, vec![2]),
        NOW
    ));
    let later = NOW + STALE_PEER_TIMEOUT_MS + 1;
    let pruned = e.prune_expired(later, later, None);
    assert_eq!(pruned.stale_announcements_pruned, 2);
    assert!(!pruned.messages_pruned);
    // A's message still comes with A's announcement; B's is gone.
    assert_eq!(
        kinds(&served(&mut e, [9; 8], later)),
        vec![MessageType::Announce.as_u8(), MessageType::Message.as_u8()]
    );
    assert!(!e.remove_announcement_for_peer(B, later, later, None));

    // An old relayed announcement without messages is dropped after its grace period.
    let mut old = packet(MessageType::Announce, B, NOW, vec![2]);
    old.ttl = 0;
    assert!(see(&mut e, old, later));
    let after_grace = later + HISTORICAL_ANNOUNCE_ORPHAN_GRACE_MS + 1;
    e.prune_expired(after_grace, after_grace, None);
    assert!(e.remove_public_messages_from(A));
    assert!(!e.remove_public_messages_from(B));
    assert!(e.is_empty());
}

#[test]
fn messages_from_unannounced_senders_are_offered_only_twice_to_a_peer() {
    let mut e = engine();
    assert!(see(&mut e, message(A, NOW, "hi"), NOW));
    assert_eq!(served(&mut e, B, NOW).len(), 1);
    assert_eq!(served(&mut e, B, NOW).len(), 1);
    assert!(served(&mut e, B, NOW).is_empty());
    assert_eq!(served(&mut e, [9; 8], NOW).len(), 1);
    assert!(see(
        &mut e,
        packet(MessageType::Announce, A, NOW, vec![1]),
        NOW
    ));
    assert_eq!(served(&mut e, B, NOW).len(), 2);
}

#[test]
fn media_is_asked_for_separately_only_when_the_filter_would_overflow() {
    let mut e = engine();
    let core = SyncTypeFlags::PUBLIC_MESSAGES
        .union(SyncTypeFlags::BOARD_POST)
        .union(SyncTypeFlags::PREKEY_BUNDLE)
        .union(all_types());
    let media = SyncTypeFlags::FRAGMENT.union(SyncTypeFlags::FILE_TRANSFER);
    assert!(!e.should_split_initial_sync(core, SyncTypeFlags::from_raw(0), 0, NOW));
    assert!(!e.should_split_initial_sync(core, media, 0, NOW));
    see(&mut e, fragment(A, NOW, 1, 0), NOW);
    see(&mut e, message(A, NOW, "hi"), NOW);
    assert!(!e.should_split_initial_sync(core, media, 0, NOW));
    assert!(e.should_split_initial_sync(core, media, 128, NOW));
    assert_eq!(e.remove_fragments_for_key(B, [1; 8]), 0);
    assert_eq!(e.remove_fragments_for_key(A, [1; 8]), 1);
}

#[test]
fn the_saved_archive_restores_signed_messages_with_their_announcements() {
    let mut e = engine();
    let mut unsigned = message(B, NOW, "unsigned");
    unsigned.signature = None;
    assert!(e.archive_snapshot().messages.is_empty());
    for p in [
        message(A, NOW - 2, "one"),
        message(A, NOW - 1, "two"),
        unsigned,
        packet(MessageType::Announce, A, NOW, vec![1]),
        packet(MessageType::Announce, B, NOW, vec![2]),
    ] {
        assert!(see(&mut e, p, NOW));
    }
    let saved = e.archive_snapshot();
    assert_eq!((saved.messages.len(), saved.announcements.len()), (2, 1));
    assert_eq!(saved.announcements[0].sender_id, A.to_vec());

    let mut fresh = engine();
    let live = message(B, NOW, "live");
    assert!(see(&mut fresh, live.clone(), NOW));
    let mut announcements = saved.announcements.clone();
    announcements.push(packet(MessageType::Announce, [9; 8], NOW, vec![3]));
    let r = fresh.restore_archive_snapshot(saved.messages.clone(), announcements, 2, NOW);
    // The oldest restored message gives way to what was already in memory.
    assert_eq!((r.added_count, r.retained_messages.len()), (2, 1));
    assert_eq!(r.retained_announcements.len(), 1);
    assert_eq!(fresh.archive_snapshot().announcements.len(), 1);
    let r = fresh.restore_archive_snapshot(vec![live], vec![], 2, NOW);
    assert_eq!(r.added_count, 0);
    assert!(fresh.remove_all_public_messages() && fresh.messages_is_empty());
}

fn record(id: &str, at: i64) -> HistoryMessageRecord {
    HistoryMessageRecord {
        id: id.into(),
        sender_peer_id: "nostr_aa".into(),
        content: format!("text {id}"),
        timestamp_secs: at,
        delivery_rank: 1,
    }
}

const SECS: i64 = 1_700_000_000;

#[test]
fn snapshots_survive_json_and_skip_broken_rows() {
    assert!(HistorySnapshot::from_json_str("[]").is_none());
    let raw = r#"{
        "version": 3,
        "messages_by_peer_id": {
            "p1": [
                {"id":"m1","sender_peer_id":"p1","content":"hi","timestamp_secs":5,"delivery_rank":2},
                {"id":"broken"}, 7
            ],
            "p2": "not a list"
        },
        "timers_by_peer_id": {"p1": "days7", "p3": "nonsense"},
        "unread_peer_ids": ["p1", 4],
        "first_unread_message_id_by_peer_id": {"p1": "m1"},
        "nostr_key_mapping": {"p1": "aa", "p2": 1},
        "geo_dm_geohash_by_peer_id": {"p1": "u4pruy"},
        "nostr_wire_modes_by_pubkey": {"aa": "nip17"},
        "sent_read_receipts": ["m1"],
        "withheld_read_receipts": ["m2"],
        "scoped_read_receipts": [{"thread_id":"nostr_a","message_id":"m3"}, {}],
        "scoped_withheld_read_receipts": [{"thread_id":"nostr_a","message_id":"m4"}],
        "pending_push_handoff_ack_ids": ["m1"],
        "deleted_message_ids": ["d1"],
        "deleted_thread_messages": [{"thread_id":"nostr_a","message_id":"d2"}],
        "deleted_before_by_key": {"p1": 9}
    }"#;
    let s = HistorySnapshot::from_json_str(raw).unwrap();
    assert!(!s.is_empty());
    assert_eq!(s.messages_by_peer_id["p1"].len(), 1);
    assert_eq!(s.timers_by_peer_id["p1"], DisappearingTimer::Days7);
    assert_eq!(s.nostr_key_mapping.len(), 1);
    assert_eq!(s.scoped_read_receipts.len(), 1);
    assert_eq!(s.deleted_before_by_key["p1"], 9);
    let again = HistorySnapshot::from_json_str(&serde_json::to_string(&s).unwrap()).unwrap();
    assert_eq!(again, s);
}

fn media(url: &str, n: u8) -> String {
    let content = format!(
        "[bitchat-media:{}]",
        serde_json::json!({ "url": url, "n": n })
    );
    content
}

#[test]
fn pruning_keeps_only_what_surviving_messages_need() {
    let old = SECS - 8 * 86_400;
    let mut s = HistorySnapshot::default();
    let row = |id: &str, at| record(id, at);
    s.messages_by_peer_id = BTreeMap::from([
        ("gone".into(), vec![row("g", SECS)]),
        ("p1".into(), vec![row("old", old), row("new", SECS)]),
        ("nostr_t".into(), vec![row("n", SECS)]),
        (
            "long".into(),
            (0..510).map(|i| row(&format!("l{i}"), SECS)).collect(),
        ),
    ]);
    s.messages_by_peer_id.get_mut("p1").unwrap()[0].content =
        media("https://media.example.com/a", 1);
    s.timers_by_peer_id = BTreeMap::from([
        ("gone".into(), DisappearingTimer::Ephemeral),
        ("p1".into(), DisappearingTimer::Days7),
        ("off".into(), DisappearingTimer::Off),
    ]);
    s.unread_peer_ids = vec!["p1".into(), "gone".into()];
    s.first_unread_message_id_by_peer_id =
        BTreeMap::from([("p1".into(), "new".into()), ("long".into(), "l0".into())]);
    s.nostr_key_mapping =
        BTreeMap::from([("p1".into(), "AA".into()), ("gone".into(), "bb".into())]);
    s.geo_dm_geohash_by_peer_id = s.nostr_key_mapping.clone();
    s.nostr_wire_modes_by_pubkey =
        BTreeMap::from([("aa".into(), "x".into()), ("bb".into(), "x".into())]);
    s.sent_read_receipts = vec!["new".into(), "old".into(), "n".into()];
    s.withheld_read_receipts = s.sent_read_receipts.clone();
    let scoped = |t: &str, m: &str| ScopedReadReceipt {
        thread_id: t.into(),
        message_id: m.into(),
    };
    s.scoped_read_receipts = vec![scoped("nostr_t", "n"), scoped("nostr_u", "n")];
    s.scoped_withheld_read_receipts = s.scoped_read_receipts.clone();
    s.pending_push_handoff_ack_ids = vec!["n".into(), "old".into()];
    s.deleted_before_by_key = BTreeMap::from([("a".into(), old), ("b".into(), SECS)]);

    let p = prune_history_snapshot(&s, SECS).snapshot;
    assert_eq!(p.messages_by_peer_id.len(), 3);
    assert_eq!(p.messages_by_peer_id["p1"].len(), 1);
    assert_eq!(p.messages_by_peer_id["long"].len(), 500);
    assert_eq!(p.messages_by_peer_id["long"][0].id, "l10");
    assert_eq!(p.timers_by_peer_id.len(), 2);
    assert_eq!(p.unread_peer_ids, vec!["p1".to_string()]);
    assert_eq!(p.first_unread_message_id_by_peer_id["p1"], "new");
    assert_eq!(p.nostr_key_mapping.len(), 1);
    assert_eq!(p.geo_dm_geohash_by_peer_id.len(), 1);
    assert!(p.nostr_wire_modes_by_pubkey.contains_key("aa"));
    assert_eq!(p.nostr_wire_modes_by_pubkey.len(), 1);
    assert_eq!(p.sent_read_receipts, vec!["new".to_string()]);
    assert_eq!(p.withheld_read_receipts, vec!["new".to_string()]);
    assert_eq!(p.scoped_read_receipts, vec![scoped("nostr_t", "n")]);
    assert_eq!(p.scoped_withheld_read_receipts.len(), 1);
    assert_eq!(p.pending_push_handoff_ack_ids, vec!["n".to_string()]);
    assert_eq!(p.deleted_before_by_key.len(), 1);
}

#[test]
fn merging_unites_both_sides_and_keeps_the_stricter_timer() {
    let mut disk = HistorySnapshot::default();
    let mut live = HistorySnapshot::default();
    let mut upgraded = record("both", SECS);
    upgraded.delivery_rank = 3;
    disk.messages_by_peer_id = BTreeMap::from([(
        "p1".into(),
        vec![record("disk", SECS - 5), record("both", SECS)],
    )]);
    live.messages_by_peer_id =
        BTreeMap::from([("p1".into(), vec![upgraded, record("live", SECS + 5)])]);
    disk.timers_by_peer_id = BTreeMap::from([("p1".into(), DisappearingTimer::Hours24)]);
    live.timers_by_peer_id = BTreeMap::from([("p1".into(), DisappearingTimer::Days7)]);
    disk.unread_peer_ids = vec!["p1".into()];
    for (side, key) in [(&mut disk, "aa"), (&mut live, "bb")] {
        side.nostr_key_mapping = BTreeMap::from([("p1".into(), key.into())]);
        side.geo_dm_geohash_by_peer_id = BTreeMap::from([("p1".into(), "u4pruy".into())]);
        side.nostr_wire_modes_by_pubkey = BTreeMap::from([(key.into(), key.into())]);
        side.sent_read_receipts = vec!["both".into()];
        side.deleted_message_ids = vec![format!("gone-{key}"), "gone".into()];
        side.deleted_thread_messages = vec![ThreadTombstone {
            thread_id: "nostr_t".into(),
            message_id: key.into(),
        }];
    }
    disk.deleted_before_by_key = BTreeMap::from([("K".into(), SECS)]);
    live.deleted_before_by_key = BTreeMap::from([("k".into(), SECS - 1)]);

    let live_timers = HashMap::from([
        ("p1".to_string(), DisappearingTimer::Off),
        ("p2".to_string(), DisappearingTimer::Ephemeral),
    ]);
    let m = merge_history_snapshots(Some(&disk), &live, &live_timers, SECS).snapshot;
    let ids: Vec<_> = m.messages_by_peer_id["p1"]
        .iter()
        .map(|r| (r.id.as_str(), r.delivery_rank))
        .collect();
    assert_eq!(ids, vec![("disk", 1), ("both", 3), ("live", 1)]);
    assert_eq!(m.timers_by_peer_id["p1"], DisappearingTimer::Hours24);
    assert_eq!(m.timers_by_peer_id["p2"], DisappearingTimer::Ephemeral);
    assert_eq!(m.nostr_key_mapping["p1"], "bb");
    assert_eq!(m.sent_read_receipts, vec!["both".to_string()]);
    assert_eq!(m.deleted_message_ids.len(), 3);
    assert_eq!(m.deleted_thread_messages.len(), 2);
    assert_eq!(
        m.deleted_before_by_key,
        BTreeMap::from([("k".into(), SECS)])
    );
    let alone = merge_history_snapshots(None, &live, &live_timers, SECS).snapshot;
    assert_eq!(alone.messages_by_peer_id["p1"].len(), 2);
}

#[test]
fn old_location_threads_move_to_their_own_cell() {
    let key = "AABBCCDDEEFF00112233";
    let old = "nostr_aabbccddeeff0011";
    let mut s = HistorySnapshot::default();
    let mut mine = record("m1", 10);
    mine.sender_peer_id = old.into();
    s.messages_by_peer_id = BTreeMap::from([
        (old.into(), vec![mine, record("dup", 30)]),
        (
            "geo_u4pruy".into(),
            vec![record("dup", 30), record("m0", 20)],
        ),
    ]);
    s.timers_by_peer_id = BTreeMap::from([(old.into(), DisappearingTimer::Hours24)]);
    s.unread_peer_ids = vec![old.into(), "geo_u4pruy".into()];
    s.nostr_key_mapping = BTreeMap::from([
        (old.into(), key.into()),
        ("other".into(), key.into()),
        // Not a hex key, and cut in the middle of a character: must not crash.
        ("nostr_x".into(), "ééééééééééééé".into()),
    ]);
    s.geo_dm_geohash_by_peer_id = BTreeMap::from([
        (old.into(), "u4pruy".into()),
        ("other".into(), "u4pruy".into()),
        ("nostr_x".into(), "u4pruy".into()),
        ("unmapped".into(), "u4pruy".into()),
    ]);
    s.deleted_before_by_key = BTreeMap::from([(old.into(), 9), ("geo_u4pruy".into(), 5)]);

    let m = migrate_legacy_location_threads(&s, |_, cell| format!("geo_{cell}"));
    let rows: Vec<_> = m.messages_by_peer_id["geo_u4pruy"]
        .iter()
        .map(|r| (r.id.as_str(), r.sender_peer_id.as_str()))
        .collect();
    assert_eq!(
        rows,
        vec![
            ("m1", "geo_u4pruy"),
            ("m0", "nostr_aa"),
            ("dup", "nostr_aa")
        ]
    );
    assert!(!m.messages_by_peer_id.contains_key(old));
    assert_eq!(
        m.timers_by_peer_id["geo_u4pruy"],
        DisappearingTimer::Hours24
    );
    assert_eq!(m.unread_peer_ids, vec!["geo_u4pruy".to_string()]);
    assert_eq!(m.nostr_key_mapping["geo_u4pruy"], key);
    assert_eq!(m.deleted_before_by_key["geo_u4pruy"], 9);
    assert!(m.nostr_key_mapping.contains_key("other"));
    let same = migrate_legacy_location_threads(&s, |_, _| old.into());
    assert_eq!(same, s);
}

#[test]
fn deletion_records_are_bounded_and_can_be_wiped() {
    let mut p = HistoryPolicyState::new();
    let ids: Vec<String> = (0..600).map(|i| format!("m{i}")).collect();
    let threads: Vec<ThreadTombstone> = ids
        .iter()
        .map(|m| ThreadTombstone {
            thread_id: "nostr_t".into(),
            message_id: m.clone(),
        })
        .collect();
    p.record_deleted_private_messages(&ids, &threads, &["K".into(), String::new()], 50);
    p.record_deleted_private_messages(&[], &[], &["k".into()], 40);
    assert!(!p.is_deleted_private_message("m0", "peer", None, 99));
    assert!(p.is_deleted_private_message("m599", "peer", None, 99));
    assert!(!p.is_deleted_private_message("m0", "nostr_t", None, 99));
    assert!(p.is_deleted_private_message("m599", "nostr_t", None, 99));
    assert!(p.is_deleted_private_message("x", "peer", Some("K"), 50));
    assert!(!p.is_deleted_private_message("x", "peer", Some("K"), 51));
    p.set_timer("a", DisappearingTimer::Hours24);
    assert!(!p.reconcile_timer("a", "a") && !p.migrate_timer("a", "a"));
    p.reconcile_timer("a", "b");
    assert_eq!(p.timer_for("b"), DisappearingTimer::Hours24);
    assert_eq!(p.active_positive_timer_count(), 2);
    p.clear_persisted_tombstones();
    assert!(!p.is_deleted_private_message("m599", "peer", None, 99));
    p.wipe();
    assert_eq!(p.timer_for("a"), DisappearingTimer::Off);
}
