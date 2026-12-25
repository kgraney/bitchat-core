//! Behaviour of the Place Feed session beyond the happy path: reactions, retraction, deletion,
//! expiry, the memory caps and what a refresh or reset leaves behind.

use bitchat_nostr::{
    NostrEvent, PlaceFeedReactionToggleAction, PlaceFeedSession, PlaceFeedSessionState,
    PlaceFeedThreadReference,
};

const CELL: &str = "u4pruy";
const NOW: i64 = 1_700_000_000;

fn id(n: u64) -> String {
    format!("{n:064x}")
}

fn event(n: u64, author: u64, kind: u32, tags: &[&[&str]], content: &str, at: i64) -> NostrEvent {
    let tags = tags
        .iter()
        .map(|t| t.iter().map(|s| s.to_string()).collect())
        .collect();
    let mut e = NostrEvent::new(id(author), at, kind, tags, content);
    e.id = id(n);
    e
}

fn note(n: u64, author: u64, at: i64) -> NostrEvent {
    event(n, author, 1, &[&["g", CELL]], &format!("note {n}"), at)
}

fn reply(n: u64, author: u64, root: u64, at: i64) -> NostrEvent {
    let root = id(root);
    event(
        n,
        author,
        1,
        &[&["g", CELL], &["e", &root, "", "root"]],
        &format!("reply {n}"),
        at,
    )
}

fn reaction(n: u64, author: u64, target: u64, emoji: &str, at: i64) -> NostrEvent {
    let target = id(target);
    event(n, author, 7, &[&["g", CELL], &["e", &target]], emoji, at)
}

fn deletion(n: u64, author: u64, targets: &[u64]) -> NostrEvent {
    let mut e = event(n, author, 5, &[&["g", CELL]], "", NOW);
    for t in targets {
        e.tags.push(vec!["e".into(), id(*t)]);
    }
    e
}

fn open() -> PlaceFeedSession {
    let mut s = PlaceFeedSession::new();
    assert_eq!(
        s.open_place(CELL, Some("Harbor".into()), false, false, false),
        Ok(true)
    );
    s
}

fn ingest(s: &mut PlaceFeedSession, e: &NostrEvent) -> bool {
    s.ingest_verified_event(e, true, false, false, NOW).accepted
}

fn reactions(s: &PlaceFeedSession, target: u64) -> Vec<(String, u32, bool)> {
    s.snapshot()
        .reactions_by_post_id
        .get(&id(target))
        .map(|r| {
            r.iter()
                .map(|a| (a.emoji.clone(), a.count, a.includes_own))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn blocked_senders_other_kinds_and_untagged_gateway_events_are_rejected() {
    let mut s = open();
    assert!(
        !s.ingest_verified_event(&note(1, 9, NOW), true, false, true, NOW)
            .accepted
    );
    assert!(!ingest(&mut s, &event(2, 9, 42, &[&["g", CELL]], "", NOW)));
    let untagged = event(3, 9, 5, &[], "", NOW);
    assert!(
        !s.ingest_verified_event(&untagged, false, false, false, NOW)
            .accepted
    );
    assert!(!ingest(
        &mut s,
        &event(5, 9, 7, &[&["g", "zzzzzz"]], "+", NOW)
    ));
    assert!(s
        .open_place("not a cell!", None, false, false, false)
        .is_err());
}

#[test]
fn a_reaction_with_two_events_goes_away_only_when_both_are_deleted() {
    let mut s = open();
    assert!(ingest(&mut s, &note(1, 9, NOW)));
    assert!(ingest(&mut s, &reaction(10, 5, 1, "🔥", NOW)));
    assert!(ingest(&mut s, &reaction(11, 5, 1, "🔥", NOW)));
    assert!(ingest(&mut s, &reaction(12, 6, 1, "🔥", NOW)));
    assert!(!ingest(&mut s, &reaction(12, 6, 1, "🔥", NOW)));
    assert_eq!(reactions(&s, 1), vec![("🔥".to_string(), 2, false)]);

    // Someone else cannot delete it.
    assert!(!ingest(&mut s, &deletion(20, 6, &[10])));
    assert!(ingest(&mut s, &deletion(21, 5, &[10])));
    assert_eq!(reactions(&s, 1), vec![("🔥".to_string(), 2, false)]);
    assert!(ingest(&mut s, &deletion(22, 5, &[11])));
    assert_eq!(reactions(&s, 1), vec![("🔥".to_string(), 1, false)]);
    assert!(!ingest(&mut s, &reaction(11, 5, 1, "🔥", NOW)));
    assert!(ingest(&mut s, &deletion(23, 6, &[12])));
    assert!(reactions(&s, 1).is_empty());
}

#[test]
fn posts_and_replies_are_deleted_only_by_their_author_even_out_of_order() {
    let mut s = open();
    assert!(ingest(&mut s, &note(1, 9, NOW)));
    assert!(ingest(&mut s, &reply(2, 8, 1, NOW)));
    assert!(!ingest(&mut s, &deletion(30, 7, &[1, 2])));
    assert!(ingest(&mut s, &deletion(31, 8, &[2])));
    assert!(s.snapshot().replies_by_root_id.is_empty());
    assert!(ingest(&mut s, &deletion(32, 9, &[1])));
    assert!(s.posts().is_empty());

    // The deletion arrives before the note.
    assert!(ingest(&mut s, &deletion(33, 9, &[3])));
    assert!(!ingest(&mut s, &note(3, 9, NOW)));
    // A deletion by somebody else does not hold back the note.
    assert!(ingest(&mut s, &deletion(34, 7, &[4])));
    assert!(ingest(&mut s, &note(4, 9, NOW)));
}

#[test]
fn toggling_a_reaction_finds_the_identity_that_made_it() {
    let mut s = open();
    assert!(ingest(&mut s, &note(1, 9, NOW)));
    let own = id(100);
    let public = id(101);
    let neighbor = id(102);
    // Reactions arrive before the identities are known.
    assert!(ingest(&mut s, &reaction(50, 102, 1, "👍", NOW)));
    assert!(matches!(
        s.plan_reaction_toggle("👍", &id(1), "", &own, None),
        Some(PlaceFeedReactionToggleAction::Add { target_geohash, .. }) if target_geohash == CELL
    ));
    s.set_own_identities("ezs42x", &[(own.clone(), CELL.into())], None);
    assert!(!s.is_own_pubkey(&own));
    s.set_own_identities(
        CELL,
        &[
            (own.to_uppercase(), CELL.into()),
            (String::new(), CELL.into()),
        ],
        Some(&public),
    );
    s.remember_own_cell_pubkey("", CELL);
    s.remember_own_cell_pubkey(&neighbor, "u4pruz");
    assert!(s.is_own_pubkey(&own) && s.is_own_pubkey(&public) && s.is_own_pubkey(&neighbor));

    match s.plan_reaction_toggle("👍", &id(1), CELL, &own, Some(&public)) {
        Some(PlaceFeedReactionToggleAction::Remove {
            actor_pubkey,
            actor_cell,
            is_public_identity,
            reaction_event_ids,
            ..
        }) => {
            assert_eq!(actor_pubkey, neighbor);
            assert_eq!(actor_cell.as_deref(), Some("u4pruz"));
            assert!(!is_public_identity);
            assert_eq!(reaction_event_ids, vec![id(50)]);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        s.plan_reaction_toggle("👍", &id(1), CELL, &own, None),
        Some(PlaceFeedReactionToggleAction::Remove { .. })
    ));

    assert!(s.record_optimistic_reaction_added(&id(1), "👍", &public, &id(51)));
    match s.plan_reaction_toggle("👍", &id(1), CELL, &own, Some(&public)) {
        Some(PlaceFeedReactionToggleAction::Remove {
            actor_cell,
            is_public_identity,
            ..
        }) => assert!(is_public_identity && actor_cell.is_none()),
        other => panic!("{other:?}"),
    }

    assert!(s.record_optimistic_reaction_added(&id(1), "👍", &own, &id(52)));
    match s.plan_reaction_toggle("👍", &id(1), CELL, &own, Some(&public)) {
        Some(PlaceFeedReactionToggleAction::Remove {
            actor_pubkey,
            actor_cell,
            ..
        }) => {
            assert_eq!(actor_pubkey, own);
            assert_eq!(actor_cell.as_deref(), Some(CELL));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(reactions(&s, 1), vec![("👍".to_string(), 3, true)]);

    s.record_retracted_reaction_event(&id(1), "👍", &own, &id(52), false);
    assert_eq!(reactions(&s, 1)[0].1, 3);
    s.record_retracted_reaction_event(&id(1), "👍", &own, &id(52), true);
    assert_eq!(reactions(&s, 1)[0].1, 2);
    // A relay replay cannot bring the retracted reaction back.
    assert!(!ingest(&mut s, &reaction(52, 100, 1, "👍", NOW)));
}

#[test]
fn others_engaging_with_our_post_notify_once_loading_is_done() {
    let mut s = open();
    s.set_own_identities(CELL, &[(id(100), CELL.into())], None);
    assert!(ingest(&mut s, &note(1, 100, NOW)));
    let early = s.ingest_verified_event(&reaction(40, 5, 1, "👍", NOW), true, false, false, NOW);
    assert!(early.engagement_notification.is_none());
    assert_eq!(s.on_primary_eose(true), PlaceFeedSessionState::Ready);

    let live = s.ingest_verified_event(&reaction(41, 6, 1, "👍", NOW), true, false, false, NOW);
    let n = live.engagement_notification.expect("notification");
    assert!(n.is_reaction && n.reaction_text.as_deref() == Some("👍"));
    assert_eq!(
        (n.place_label.as_str(), n.body.as_str()),
        ("Harbor", "note 1")
    );
    assert_eq!(n.sender_nickname, "anon#0006");
    assert!(live.schedule_deletion_watch && live.schedule_live_missing_target_sweep);

    let mut named = reaction(42, 7, 1, "🔥", NOW);
    named.tags.push(vec!["n".into(), "bob".into()]);
    let named = s.ingest_verified_event(&named, true, false, false, NOW);
    assert_eq!(
        named.engagement_notification.unwrap().sender_nickname,
        "bob"
    );

    let r = s.ingest_verified_event(&reply(43, 8, 1, NOW), true, false, false, NOW);
    let r = r.engagement_notification.expect("reply notification");
    assert!(!r.is_reaction && r.body == "reply 43");

    // Our own, old and unrelated reactions stay quiet.
    for e in [
        reaction(44, 100, 1, "🎉", NOW),
        reaction(45, 9, 1, "🎉", NOW - 3_600),
        reaction(46, 9, 77, "🎉", NOW),
    ] {
        let out = s.ingest_verified_event(&e, true, false, false, NOW);
        assert!(out.accepted && out.engagement_notification.is_none());
    }
}

#[test]
fn optimistic_posts_and_replies_show_at_once_and_resolve_their_cell() {
    let mut s = open();
    let mut own = note(1, 100, NOW);
    own.tags
        .push(vec!["expiration".into(), (NOW + 60).to_string()]);
    assert!(s.record_optimistic_post(&own, CELL, Some("me".into()), true, true, None, None, &[]));
    assert!(!s.record_optimistic_post(&own, CELL, None, false, false, None, None, &[]));
    let post = &s.posts()[0];
    assert!(post.is_urgent && post.is_teleported);
    assert_eq!(post.expires_at_secs, Some(NOW + 60));
    assert!(s.has_any_expiring_post());

    let to_root = PlaceFeedThreadReference {
        root_event_id: id(1),
        reply_event_id: None,
        reply_author_pubkey: None,
    };
    assert_eq!(s.thread_geohash(&to_root).as_deref(), Some(CELL));
    assert!(s.record_optimistic_post(
        &reply(2, 100, 1, NOW),
        CELL,
        None,
        false,
        false,
        None,
        Some(&to_root),
        &[]
    ));
    // A reply whose root was never loaded takes its parent's cell.
    assert!(ingest(&mut s, &reply(3, 7, 90, NOW)));
    let to_reply = PlaceFeedThreadReference {
        root_event_id: id(90),
        reply_event_id: Some(id(3)),
        reply_author_pubkey: None,
    };
    assert_eq!(s.thread_geohash(&to_reply).as_deref(), Some(CELL));
    let unknown = PlaceFeedThreadReference {
        root_event_id: id(91),
        reply_event_id: None,
        reply_author_pubkey: None,
    };
    assert_eq!(s.thread_geohash(&unknown), None);
    assert!(s.record_optimistic_post_deleted(&id(2)));
    assert!(!s.record_optimistic_post_deleted(&id(2)));
}

#[test]
fn expiry_removes_posts_replies_and_reactions_and_blocks_replay() {
    let mut s = open();
    let mut short = note(1, 9, NOW);
    short
        .tags
        .push(vec!["expiration".into(), (NOW + 10).to_string()]);
    let mut short_reply = reply(4, 8, 3, NOW);
    short_reply
        .tags
        .push(vec!["expiration".into(), (NOW + 10).to_string()]);
    for e in [
        &short,
        &reply(2, 8, 1, NOW),
        &note(3, 9, NOW),
        &short_reply,
        &reaction(5, 7, 1, "👍", NOW),
        &reaction(6, 7, 3, "👍", NOW),
    ] {
        assert!(ingest(&mut s, e));
    }
    assert_eq!(s.prune_expired_posts(NOW + 9), 0);
    assert_eq!(s.prune_expired_posts(NOW + 10), 3);
    let snap = s.snapshot();
    assert_eq!(snap.posts.len(), 1);
    assert!(snap.replies_by_root_id.is_empty() && !snap.has_any_expiring_post);
    assert!(reactions(&s, 1).is_empty());
    assert_eq!(reactions(&s, 3).len(), 1);
    assert!(!ingest(&mut s, &reply(2, 8, 1, NOW)));
}

#[test]
fn only_the_newest_500_posts_and_200_replies_per_thread_stay() {
    let mut s = open();
    assert!(ingest(&mut s, &note(1, 9, NOW - 1_000)));
    assert!(ingest(&mut s, &reply(2, 9, 1, NOW)));
    assert!(ingest(&mut s, &reaction(3, 9, 1, "👍", NOW)));
    for n in 0..500 {
        assert!(ingest(&mut s, &note(1_000 + n, 9, NOW - 900 + n as i64)));
    }
    assert_eq!(s.posts().len(), 500);
    assert!(s.posts().iter().all(|p| p.id != id(1)));
    assert!(s.snapshot().replies_by_root_id.is_empty());
    assert!(reactions(&s, 1).is_empty());

    for n in 0..201 {
        assert!(ingest(&mut s, &reply(5_000 + n, 9, 1_499, NOW + n as i64)));
    }
    let snap = s.snapshot();
    let thread = &snap.replies_by_root_id[&id(1_499)];
    assert_eq!(thread.len(), 200);
    assert_eq!(thread[0].id, id(5_001));
}

#[test]
fn threads_and_reactions_to_unknown_notes_are_bounded() {
    let mut s = open();
    assert!(ingest(&mut s, &note(1, 9, NOW)));
    assert!(ingest(&mut s, &reply(2, 9, 1, NOW)));
    for n in 0..600 {
        assert!(ingest(&mut s, &reply(10_000 + n, 9, 20_000 + n, NOW)));
    }
    let threads = s.snapshot().replies_by_root_id;
    assert!(threads.len() <= 500 && threads.contains_key(&id(1)));

    s.set_own_identities(CELL, &[(id(100), CELL.into())], None);
    assert!(s.record_optimistic_reaction_added(&id(1), "👍", &id(100), &id(99)));
    for n in 0..2_100 {
        assert!(ingest(
            &mut s,
            &reaction(30_000 + n, 9, 40_000 + n, "👍", NOW)
        ));
    }
    assert!(s.snapshot().reactions_by_post_id.len() <= 1_001);
    assert_eq!(reactions(&s, 1), vec![("👍".to_string(), 1, true)]);

    // A flood on one loaded note is trimmed too, without losing our own reaction.
    for n in 0..2_100 {
        assert!(ingest(
            &mut s,
            &reaction(50_000 + n, 60_000 + n, 1, "👍", NOW)
        ));
    }
    let total = &reactions(&s, 1)[0];
    assert!(total.1 <= 2_001 && total.2, "{total:?}");
}

#[test]
fn deletion_watch_covers_notes_and_recent_reactions_and_only_changes_are_reported() {
    let mut s = open();
    assert_eq!(s.next_deletion_watch_ids(), None);
    for e in [
        note(1, 9, NOW - 5),
        reply(2, 9, 1, NOW),
        reaction(3, 9, 1, "👍", NOW),
    ] {
        assert!(ingest(&mut s, &e));
    }
    let ids = s.next_deletion_watch_ids().unwrap();
    assert_eq!(ids, vec![id(2), id(1), id(3)]);
    s.commit_deletion_watch_ids(&ids);
    assert_eq!(s.next_deletion_watch_ids(), None);
    for n in 0..260 {
        assert!(ingest(&mut s, &note(100 + n, 9, NOW - 100)));
        assert!(ingest(&mut s, &reaction(500 + n, 9, 100 + n, "👍", NOW)));
    }
    assert_eq!(s.next_deletion_watch_ids().unwrap().len(), 250);
}

#[test]
fn missing_targets_are_fetched_once_and_can_be_rolled_back() {
    let mut s = open();
    assert!(ingest(&mut s, &reply(2, 9, 70, NOW)));
    assert!(ingest(&mut s, &reaction(3, 9, 71, "👍", NOW)));
    let mut batch = s.start_missing_target_fetch("a", true);
    batch.sort();
    assert_eq!(batch, vec![id(70), id(71)]);
    assert!(s.is_live_missing_target_sub("a"));
    assert!(s.start_missing_target_fetch("b", false).is_empty());
    s.rollback_missing_target_fetch("a");
    assert!(!s.is_live_missing_target_sub("a"));
    assert_eq!(s.start_missing_target_fetch("c", true).len(), 2);
    assert!(!s.note_missing_target_arrived("c", &id(70)));
    assert!(s.note_missing_target_arrived("c", &id(71)));
    assert!(!s.note_missing_target_arrived("c", &id(71)));
    s.close_missing_target_sub("c");
}

#[test]
fn a_recent_cached_root_is_forwarded_before_the_event_that_refers_to_it() {
    let mut s = open();
    assert!(ingest(&mut s, &note(1, 9, NOW - 3_600)));
    let out = s.ingest_verified_event(&reply(2, 8, 1, NOW), true, false, false, NOW);
    let ids: Vec<_> = out
        .gateway_forwards
        .iter()
        .map(|f| f.event.id.clone())
        .collect();
    assert_eq!(ids, vec![id(1), id(2)]);
    let forwards = s.plan_local_gateway_forwards(&reaction(3, 8, 1, "👍", NOW), CELL, NOW);
    assert_eq!(forwards.len(), 1);
    let from_mesh = s.ingest_verified_event(&reply(4, 8, 1, NOW), false, false, false, NOW);
    assert!(from_mesh.accepted && from_mesh.gateway_forwards.is_empty());
}

#[test]
fn reopening_refreshing_and_resetting() {
    let mut s = open();
    assert_eq!(s.on_primary_eose(false), PlaceFeedSessionState::Connecting);
    assert!(ingest(&mut s, &note(1, 9, NOW)));
    assert_eq!(s.open_place(CELL, None, false, false, true), Ok(false));
    assert_eq!(s.prepare_refresh(false, true), vec![CELL.to_string()]);
    assert_eq!(s.posts().len(), 1);
    assert_eq!(s.prepare_refresh(true, true).len(), 9);
    assert!(s.posts().is_empty());
    s.reset_all();
    let snap = s.snapshot();
    assert_eq!(snap.state, PlaceFeedSessionState::Idle);
    assert!(snap.target_geohash.is_none() && snap.subscribed_geohashes.is_empty());
    assert!(s.prepare_refresh(true, false).is_empty());
}
