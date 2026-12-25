//! A wrong clock, a full queue or a flood must not lose events for good.

use bitchat_nostr::*;
const NOW: i64 = 1_700_000_000;
const DAY: i64 = 86_400;

fn dm(a: &NostrKeypair, b: &NostrKeypair, at: i64) -> NostrEvent {
    create_private_message(
        "hi",
        &b.public_key_hex,
        &a.private_key_hex,
        EnvelopeFormat::Nip44V2,
        at,
    )
    .unwrap()
}
fn open_dm(
    w: &NostrEvent,
    b: &NostrKeypair,
    d: &mut NostrEventDeduplicator,
    now: i64,
) -> Result<DecryptedPrivateMessage, NostrDmDropReason> {
    preflight_and_decrypt_dm_gift_wrap(
        w,
        &b.private_key_hex,
        &b.public_key_hex,
        d,
        now,
        DM_SUBSCRIBE_LOOKBACK_SECS,
    )
}

#[test]
fn wrap_judged_too_old_by_a_fast_clock_is_accepted_after_correction() {
    let (a, b) = (generate_keypair().unwrap(), generate_keypair().unwrap());
    let w = dm(&a, &b, NOW);
    let mut d = NostrEventDeduplicator::new(100);
    assert!(open_dm(&w, &b, &mut d, NOW + 30 * DAY).is_err());
    assert_eq!(open_dm(&w, &b, &mut d, NOW).err(), None);
}

#[test]
fn repeated_text_after_clock_correction_is_still_acceptable_to_recipient() {
    let (a, b) = (generate_keypair().unwrap(), generate_keypair().unwrap());
    let mut clock = StandardRumorClock::default();
    clock.next_created_at(&b.public_key_hex, "ok", NOW + DAY);
    let at = clock.next_created_at(&b.public_key_hex, "ok", NOW);
    let pair = create_nip17_private_message_with_self_copy(
        "ok",
        &b.public_key_hex,
        &a.private_key_hex,
        &[],
        at,
        NOW,
        0,
    )
    .unwrap();
    let mut d = NostrEventDeduplicator::new(100);
    assert_eq!(open_dm(&pair.to_recipient, &b, &mut d, NOW).err(), None);
}

#[test]
fn gate_lets_a_future_wrap_through_again_after_clock_correction() {
    let (a, b) = (generate_keypair().unwrap(), generate_keypair().unwrap());
    let w = dm(&a, &b, NOW);
    let mut d = NostrEventDeduplicator::new(100);
    let mut gate = RelayInboundAdmissionGate::default();
    assert_eq!(
        gate.admit_event("r", &w, None, None, false, 1),
        RelayEventAdmission::Admit
    );
    assert!(open_dm(&w, &b, &mut d, NOW - 5 * DAY).is_err());
    assert!(gate.forget_event(&w.id));
    assert!(!gate.forget_event(&w.id));
    assert!(
        open_dm(&w, &b, &mut d, NOW).is_ok(),
        "pipeline alone recovers"
    );
    assert_eq!(
        gate.admit_event("r", &w, None, None, false, 2),
        RelayEventAdmission::Admit
    );
}

fn id(n: u64) -> String {
    format!("{n:064x}")
}
fn ev(n: u64, author: u64, kind: u32, tags: Vec<Vec<String>>, c: &str) -> NostrEvent {
    let mut e = NostrEvent::new(id(author), NOW, kind, tags, c);
    e.id = id(n);
    e
}
fn react(n: u64, author: u64, target: u64) -> NostrEvent {
    ev(
        n,
        author,
        7,
        vec![
            vec!["g".into(), "u4pruy".into()],
            vec!["e".into(), id(target)],
        ],
        "+",
    )
}
#[test]
fn reactions_swept_before_their_note_arrives_can_be_replayed() {
    let mut s = PlaceFeedSession::new();
    s.open_place("u4pruy", None, false, false, false).unwrap();
    // 200 honest reactions, each to its own not-yet-loaded note, then a stranger's flood.
    for i in 0..200u64 {
        s.ingest_verified_event(&react(100_000 + i, 7, 1_000 + i), true, false, false, NOW);
    }
    for i in 0..1_000u64 {
        s.ingest_verified_event(&react(200_000 + i, 8, 50_000 + i), true, false, false, NOW);
    }
    for i in 0..200u64 {
        s.ingest_verified_event(
            &ev(
                1_000 + i,
                9,
                1,
                vec![vec!["g".into(), "u4pruy".into()]],
                "n",
            ),
            true,
            false,
            false,
            NOW,
        );
        s.ingest_verified_event(&react(100_000 + i, 7, 1_000 + i), true, false, false, NOW);
    }
    let snap = s.snapshot();
    let missing = (0..200u64)
        .filter(|i| !snap.reactions_by_post_id.contains_key(&id(1_000 + i)))
        .count();
    assert_eq!(missing, 0, "notes whose reaction is lost");
}

#[test]
fn requeue_reports_the_entry_it_evicts() {
    let mut q = PendingEventQueue::new(1, 3);
    let r = vec!["r".to_string()];
    q.record_in_flight_write(react(1, 1, 1), "{}".into(), "r", 1, false, 0, None, 0);
    let queued = q
        .enqueue(react(2, 1, 1), &r, None, None, false, None, 0, None)
        .queue_id
        .unwrap();
    assert_eq!(q.requeue_in_flight_for_connection("r", 1, true, true, 1), 1);
    let (_, dropped) = q.pending_for_relay("r", 1);
    assert_eq!(dropped, vec![queued]);
}

#[test]
fn an_unchanged_relay_list_is_not_a_failed_lookup() {
    let kp = generate_keypair().unwrap();
    let list = |relay: &str, at| {
        create_dm_relay_list_event(&[relay.into()], &kp.private_key_hex, at).unwrap()
    };
    let (current, older) = (
        list("wss://a.example.org", 400),
        list("wss://b.example.org", 300),
    );
    let cooldown = 600_000;
    let mut r = DmRelayListResolverState::new(cooldown);
    let mut lookup_at = |now: u64, event: &NostrEvent| {
        let DmRelayLookupRequestOutcome::StartNow { lookup } =
            r.request_lookup(&kp.public_key_hex, now)
        else {
            panic!("no lookup at {now}")
        };
        let out = r.on_event(
            &kp.public_key_hex,
            &lookup.subscription_id,
            lookup.generation,
            event,
            now,
        );
        r.finish_lookup(&kp.public_key_hex, &lookup.subscription_id, now);
        let retry_blocked = matches!(
            r.request_lookup(&kp.public_key_hex, now + cooldown - 1),
            DmRelayLookupRequestOutcome::Skip
        );
        (out, retry_blocked)
    };
    let (first, blocked) = lookup_at(1_000_000, &current);
    assert!(matches!(first, DmRelayEventOutcome::Resolved { .. }) && blocked);
    // Still open for a newer list from a slower relay, but no early retry after it ends.
    assert_eq!(
        lookup_at(2_000_000, &current),
        (DmRelayEventOutcome::Ignored, true)
    );
    // An older list confirms nothing, so the lookup is retried early.
    assert_eq!(
        lookup_at(3_000_000, &older),
        (DmRelayEventOutcome::Ignored, false)
    );
}

#[test]
fn deduplicator_forgets_any_position_and_keeps_its_order() {
    for victim in 0..3 {
        let mut d = NostrEventDeduplicator::new(3);
        let ids = ["a", "b", "c"];
        for i in ids {
            assert!(!d.is_duplicate(i));
        }
        assert!(d.forget(ids[victim]));
        assert!(!d.forget(ids[victim]));
        assert_eq!(d.len(), 2);
        assert!(!d.is_duplicate("d"));
        // At capacity again: the next one evicts the oldest survivor.
        assert!(!d.is_duplicate("e"));
        let oldest = ids[usize::from(victim == 0)];
        assert!(!d.contains(oldest));
        assert_eq!(d.len(), 3);
    }
    let mut d = NostrEventDeduplicator::new(1);
    d.is_duplicate("only");
    assert!(d.forget("only") && d.is_empty());
    assert!(!d.is_duplicate("next") && d.is_duplicate("next"));
}
