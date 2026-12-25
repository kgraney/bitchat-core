//! Relay write rescue, isolation contexts, end-of-stored-events tracking, and the favorites rules
//! that stop one contact from taking over another's identity.

use bitchat_nostr::{
    can_bind_nostr_identity_from_unauthenticated_channel, encode_npub,
    encode_signed_favorite_control, evaluate_inbound_favorite_control, friend_invite_sign_binding,
    friend_invite_sign_ed25519_binding, generate_keypair, resolve_event_isolation_context,
    resolve_filter_isolation_context, FavoriteControlAdmission, FavoriteControlAdmissionInput,
    FavoriteControlRejectReason, FavoriteControlTransport, FavoriteNotificationQueue,
    FavoritesStore, NostrEvent, NostrFilter, PendingEventQueue, PublishConfirmationTracker,
    RelayEoseRegistry, RelayIsolationContext, UnauthenticatedBindingContext,
};
use ed25519_dalek::SigningKey;

fn event(n: u64, kind: u32, tags: &[[&str; 2]]) -> NostrEvent {
    let tags = tags
        .iter()
        .map(|t| t.iter().map(|s| s.to_string()).collect())
        .collect();
    let mut e = NostrEvent::new(format!("{:064x}", 9), 1_000, kind, tags, "x");
    e.id = format!("{n:064x}");
    e
}

fn relays(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| s.to_string()).collect()
}

fn queue_with(n: u64, on: &[&str], owner: Option<&str>) -> (PendingEventQueue, u64) {
    let mut q = PendingEventQueue::new(2, 2);
    let id = q
        .enqueue(
            event(n, 1, &[]),
            &relays(on),
            None,
            None,
            false,
            owner.map(str::to_string),
            100,
            None,
        )
        .queue_id
        .unwrap();
    (q, id)
}

#[test]
fn writes_lost_with_their_connection_are_queued_again_in_order() {
    let mut q = PendingEventQueue::new(10, 2);
    for (n, at) in [(1, 300), (2, 200), (3, 100)] {
        q.record_in_flight_write(
            event(n, 1, &[]),
            format!("m{n}"),
            "r1",
            7,
            false,
            at,
            None,
            0,
        );
    }
    q.record_in_flight_write(event(4, 1, &[]), "m4".into(), "r1", 8, false, 50, None, 0);
    q.record_in_flight_write(event(5, 1, &[]), "m5".into(), "r1", 7, true, 50, None, 0);
    q.record_in_flight_write(
        event(6, 1, &[]),
        "m6".into(),
        "r1",
        7,
        false,
        50,
        Some(400),
        0,
    );
    q.record_in_flight_write(event(7, 1, &[]), "m7".into(), "r1", 7, false, 50, None, 2);
    // Needs location permission, expired, and out of retries are all left out.
    assert_eq!(
        q.requeue_in_flight_for_connection("r1", 7, true, false, 500),
        3
    );
    let (pending, _) = q.pending_for_relay("r1", 500);
    let messages: Vec<_> = pending
        .iter()
        .map(|p| (p.encoded_message.clone().unwrap(), p.retry_count))
        .collect();
    assert_eq!(
        messages,
        vec![("m3".into(), 1), ("m2".into(), 1), ("m1".into(), 1)]
    );
    assert_eq!(
        q.requeue_in_flight_for_connection("r1", 8, false, true, 500),
        0
    );
    assert_eq!(
        q.requeue_in_flight_for_connection("r1", 8, true, true, 500),
        0
    );
}

#[test]
fn a_failed_write_joins_the_queued_copy_or_evicts_the_oldest() {
    let (mut q, id) = queue_with(1, &["r2"], None);
    let token = q.record_in_flight_write(event(1, 1, &[]), "m".into(), "r1", 1, false, 1, None, 0);
    let eid = event(1, 1, &[]).id;
    assert!(!q.finish_in_flight_write(&eid, "r1", token + 1, false, true, true, 200));
    assert!(q.finish_in_flight_write(&eid, "r1", token, false, true, true, 200));
    assert_eq!(q.len(200), 1);
    assert!(q.has_pending_for("r1", 200));
    for n in [2, 3] {
        let token =
            q.record_in_flight_write(event(n, 1, &[]), "m".into(), "r1", 1, false, 1, None, 0);
        assert!(q.finish_in_flight_write(&event(n, 1, &[]).id, "r1", token, false, true, true, 9));
    }
    assert_eq!((q.len(200), q.overflow_drop_count()), (2, 1));
    assert!(!q.remove(id));
    let token = q.record_in_flight_write(event(9, 1, &[]), "m".into(), "r1", 1, false, 1, None, 0);
    assert!(!q.finish_in_flight_write(&event(9, 1, &[]).id, "r1", token, true, true, true, 9));
}

#[test]
fn removing_a_relay_drops_only_events_with_nowhere_else_to_go() {
    let (mut q, id) = queue_with(1, &["r1", "r2"], Some("sub"));
    assert!(q.remove_relay_for_owners("r1", &[]).is_empty());
    assert!(q
        .remove_relay_for_owners("r1", &relays(&["other"]))
        .is_empty());
    assert!(q
        .remove_relay_for_owners("r1", &relays(&["sub"]))
        .is_empty());
    assert!(!q.has_pending_for("r1", 100));
    assert_eq!(q.remove_relay("r2"), vec![id]);
    assert!(q.is_empty(100));

    let (mut q, id) = queue_with(1, &["r1"], Some("sub"));
    assert_eq!(q.remove_relay_for_owners("r1", &relays(&["sub"])), vec![id]);
    let (mut q, id) = queue_with(1, &["r1"], Some("sub"));
    assert_eq!(q.remove_by_owner("sub"), vec![id]);
    let (mut q, id) = queue_with(1, &["r1", "r2"], None);
    assert!(!q.mark_delivered(id, "r1"));
    assert!(q.mark_delivered(id, "r2"));
    q.enqueue(
        event(2, 1, &[]),
        &relays(&["r1"]),
        None,
        Some(5),
        true,
        None,
        1,
        None,
    );
    q.enqueue(
        event(3, 1, &[]),
        &relays(&["r1"]),
        None,
        None,
        false,
        None,
        1,
        None,
    );
    assert_eq!(q.remove_live_location_events().len(), 1);
    q.clear();
    assert!(q.is_empty(1));
}

#[test]
fn a_failed_write_counts_as_a_refusal_only_once() {
    let mut t = PublishConfirmationTracker::new();
    let first = t.expect("e", &relays(&["r1"]), &relays(&["r2"])).unwrap();
    assert!(t.on_write_finished("other", "r1", 1, false).is_none());
    assert!(t.on_write_finished("e", "r3", first.token, false).is_none());
    assert!(t.on_write_finished("e", "r1", first.token, true).is_none());
    // The write was already reported as finished.
    assert!(t.on_write_finished("e", "r1", first.token, false).is_none());
    assert!(t.has_pending_for("r1"));
    let again = t.expect("e", &relays(&["r1"]), &[]).unwrap();
    assert_eq!(again.superseded_token, Some(first.token));
    // Two answers are due from r1: the stale refusal must not fail the new attempt.
    assert!(t.on_answer("e", "r1", false, true).is_none());
    let done = t.on_write_finished("e", "r1", again.token, false).unwrap();
    assert!(!done.accepted && done.token == again.token);

    t.expect("f", &relays(&["r1"]), &relays(&["r2"])).unwrap();
    assert!(t.on_answer("f", "r1", true, true).unwrap().accepted);
    let flush = t.on_relay_connected("r2");
    assert!(flush.len() == 1 && flush[0].already_confirmed);
    assert!(!t.has_pending_for("r2"));
    t.expect("g", &relays(&["r1"]), &[]).unwrap();
    assert_eq!(t.on_relay_gone("r1").len(), 1);
    t.expect("h", &relays(&["r1"]), &[]).unwrap();
    assert_eq!(t.fail_all().len(), 1);
    assert!(t.expect("i", &[], &relays(&[" "])).is_none());
}

#[test]
fn stored_events_are_complete_once_every_relay_answered_or_left() {
    let mut r = RelayEoseRegistry::new();
    r.register("s".into(), &relays(&["r1", "r2", "r3"]), 1, true, false);
    assert!(r.mark_subscribed("s", "r1") && !r.mark_subscribed("s", "r9"));
    assert!(r.mark_subscribed("s", "r2"));
    assert!(!r.consume_grace_schedule("s"));
    assert!(r.record_eose("s", "r9").is_none() && r.record_eose("x", "r1").is_none());
    assert!(!r.record_eose("s", "r1").unwrap().is_complete());
    assert!(r.consume_grace_schedule("s") && !r.consume_grace_schedule("s"));
    assert!(r.mark_send_failed("s", "r2").unwrap().is_complete());
    assert!(r.mark_send_failed("x", "r2").is_none());
    assert_eq!(r.drop_relay("r3"), vec!["s".to_string()]);
    assert!(r.remove("s").is_some() && r.get("s").is_none());

    // One that must keep its relays goes back to waiting until a request really went out.
    r.register("k".into(), &relays(&["r1"]), 1, false, true);
    r.mark_subscribed("k", "r1");
    let back = r.mark_send_failed("k", "r1").unwrap();
    assert!(back.awaiting_send.contains("r1") && !back.is_complete());
    r.mark_subscribed("k", "r1");
    assert!(r.drop_relay("r1").is_empty());
    r.mark_subscribed("k", "r1");
    r.mark_req_write_succeeded("k");
    assert_eq!(r.drop_relay("r1"), vec!["k".to_string()]);
    r.clear();
}

fn filter(kinds: &[u32], authors: &[&str], tag: Option<(&str, &str)>) -> NostrFilter {
    let mut f = NostrFilter {
        kinds: Some(kinds.to_vec()),
        ..Default::default()
    };
    if !authors.is_empty() {
        f.authors = Some(relays(authors));
    }
    if let Some((k, v)) = tag {
        f.tag_filters
            .insert(k.into(), vec![String::new(), v.into()]);
    }
    f
}

#[test]
fn traffic_for_different_purposes_uses_different_tor_streams() {
    use RelayIsolationContext as Ctx;
    let long = format!("  {}é", "A".repeat(63));
    for (f, want) in [
        (filter(&[1_401], &[], None), Ctx::NostrCourier),
        (
            filter(&[1], &[], Some(("g", "U4PRUY"))),
            Ctx::nostr_geo("u4pruy"),
        ),
        (
            filter(&[1], &[], Some(("#r", " room "))),
            Ctx::nostr_geo("bridge-room"),
        ),
        (filter(&[1], &["a"], Some(("g", "u4pruy"))), Ctx::NostrFeed),
        (filter(&[0], &["a"], None), Ctx::NostrFeed),
        (filter(&[1_059], &[], Some(("g", "u4pruy"))), Ctx::NostrDm),
        (filter(&[4, 5], &["a"], None), Ctx::NostrDm),
    ] {
        if want == Ctx::NostrCourier {
            let courier = event(1, bitchat_nostr::EventKind::CourierDrop.as_u32(), &[]);
            assert_eq!(resolve_event_isolation_context(&courier, None), want);
            let f = filter(&[courier.kind], &[], None);
            assert_eq!(resolve_filter_isolation_context(&f, None), want);
        } else {
            assert_eq!(resolve_filter_isolation_context(&f, None), want, "{f:?}");
        }
    }
    let f = filter(&[1], &[], None);
    let explicit = resolve_filter_isolation_context(&f, Some(Ctx::NostrGeo(long.clone())));
    assert_eq!(explicit, Ctx::NostrGeo("a".repeat(63)));
    assert_eq!(
        resolve_filter_isolation_context(&f, Some(Ctx::NostrLegacy)),
        Ctx::NostrLegacy
    );
    let e = event(1, 1, &[["G", "u4pruy"]]);
    assert_eq!(
        resolve_event_isolation_context(&e, None),
        Ctx::nostr_geo("u4pruy")
    );
    let e = event(1, 1, &[["r", "room"]]);
    assert_eq!(
        resolve_event_isolation_context(&e, None),
        Ctx::nostr_geo("bridge-room")
    );
    assert_eq!(
        resolve_event_isolation_context(&e, Some(Ctx::NostrGeo(long))),
        Ctx::NostrGeo("a".repeat(63))
    );
    assert_eq!(
        resolve_event_isolation_context(&event(1, 1, &[]), None),
        Ctx::NostrDm
    );
    let names: Vec<_> = [
        Ctx::NostrGeo(String::new()),
        Ctx::NostrCourier,
        Ctx::NostrLegacy,
    ]
    .iter()
    .map(Ctx::raw_value)
    .collect();
    assert_eq!(names, vec!["nostr-geo", "nostr-courier", "nostr"]);
}

struct Peer {
    noise: [u8; 32],
    ed: [u8; 32],
    npub: String,
    hex: String,
    signed: String,
}

fn peer(seed: u8) -> Peer {
    let kp = generate_keypair().unwrap();
    let nostr_priv: [u8; 32] = hex::decode(&kp.private_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let public: [u8; 32] = hex::decode(&kp.public_key_hex).unwrap().try_into().unwrap();
    let npub = encode_npub(&public).unwrap();
    let noise = [seed; 32];
    let ed_seed = [seed + 100; 32];
    let ed = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();
    let schnorr = friend_invite_sign_binding(&nostr_priv, &noise, &ed).unwrap();
    let co = friend_invite_sign_ed25519_binding(&ed_seed, &noise, &ed, &npub).unwrap();
    let signed =
        encode_signed_favorite_control(&npub, &noise, &ed, &schnorr, Some(&co), false).unwrap();
    Peer {
        noise,
        ed,
        npub,
        hex: kp.public_key_hex.clone(),
        signed,
    }
}

fn from_nostr(
    p: &Peer,
    content: &str,
    resolved: Option<[u8; 32]>,
) -> FavoriteControlAdmissionInput {
    FavoriteControlAdmissionInput {
        content: content.into(),
        transport: FavoriteControlTransport::NostrAccountDm {
            authenticated_sender_pubkey_hex: p.hex.clone(),
            resolved_noise_public_key: resolved,
        },
        local_noise_public_key: [0xEE; 32],
        is_sender_blocked: false,
        stores_loaded: true,
        existing_npub_owner_noise_key: None,
        existing_stored_nostr_pubkey_for_target: None,
        is_locally_known_contact: false,
        pinned_signing_key: None,
        authenticated_noise_signing_key: None,
    }
}

fn reason(input: &FavoriteControlAdmissionInput) -> Option<FavoriteControlRejectReason> {
    match evaluate_inbound_favorite_control(input) {
        FavoriteControlAdmission::Reject { reason } => Some(reason),
        FavoriteControlAdmission::Admit { .. } => None,
    }
}

#[test]
fn favorites_over_nostr_need_proof_and_never_steal_an_identity() {
    use FavoriteControlRejectReason as Why;
    let p = peer(1);
    let other = peer(2);
    let invite = from_nostr(&p, &p.signed, None);
    match evaluate_inbound_favorite_control(&invite) {
        FavoriteControlAdmission::Admit {
            noise_public_key,
            bind_nostr_npub,
            pin_signing_key,
            ..
        } => {
            assert_eq!(noise_public_key, p.noise);
            assert_eq!(bind_nostr_npub.as_deref(), Some(p.npub.as_str()));
            assert!(pin_signing_key);
        }
        other => panic!("{other:?}"),
    }

    let check = |change: &dyn Fn(&mut FavoriteControlAdmissionInput), why: Why| {
        let mut i = invite.clone();
        change(&mut i);
        assert_eq!(reason(&i), Some(why));
    };
    check(&|i| i.content = "hello".into(), Why::NotFavoriteControl);
    check(&|i| i.is_sender_blocked = true, Why::SenderBlocked);
    check(&|i| i.stores_loaded = false, Why::StoresNotLoaded);
    check(
        &|i| i.transport = FavoriteControlTransport::NostrGeohashDm,
        Why::GeohashDmForbidden,
    );
    check(
        &|i| i.content = "[FAVORITED]".into(),
        Why::UnverifiedIdentityBinding,
    );
    check(
        &|i| i.content = format!("[FAVORITED]:{}", other.npub),
        Why::NpubMismatchWithAuthenticatedSender,
    );
    check(
        &|i| i.content = "[FAVORITED]:junk".into(),
        Why::NpubMismatchWithAuthenticatedSender,
    );
    check(
        &|i| i.pinned_signing_key = Some([7; 32]),
        Why::UnverifiedIdentityBinding,
    );
    check(
        &|i| {
            i.transport = FavoriteControlTransport::NostrAccountDm {
                authenticated_sender_pubkey_hex: "junk".into(),
                resolved_noise_public_key: None,
            }
        },
        Why::NpubMismatchWithAuthenticatedSender,
    );

    let known = from_nostr(&p, "[FAVORITED]", Some(p.noise));
    assert_eq!(reason(&known), None);
    let mut myself = known.clone();
    myself.local_noise_public_key = p.noise;
    assert_eq!(reason(&myself), Some(Why::SelfSender));
    let mut taken = known.clone();
    taken.existing_npub_owner_noise_key = Some(other.noise);
    assert_eq!(reason(&taken), Some(Why::NpubOwnedByAnotherPeer));
    let mut differs = known;
    differs.existing_stored_nostr_pubkey_for_target = Some(other.npub.clone());
    assert!(matches!(
        evaluate_inbound_favorite_control(&differs),
        FavoriteControlAdmission::Admit {
            bind_nostr_npub: None,
            ..
        }
    ));
}

#[test]
fn favorites_over_bluetooth_bind_only_the_proven_sender() {
    let p = peer(1);
    let mut input = from_nostr(&p, "[UNFAVORITED]", None);
    input.transport = FavoriteControlTransport::BleMesh {
        sender_noise_public_key: p.noise,
    };
    let bound = |i: &FavoriteControlAdmissionInput| match evaluate_inbound_favorite_control(i) {
        FavoriteControlAdmission::Admit {
            is_favorite,
            bind_nostr_npub,
            ..
        } => (is_favorite, bind_nostr_npub.is_some()),
        other => panic!("{other:?}"),
    };
    assert_eq!(bound(&input), (false, false));
    input.content = format!("[FAVORITED]:{}", p.npub);
    assert_eq!(bound(&input), (true, false));
    input.content = p.signed.clone();
    assert_eq!(bound(&input), (true, true));
    input.existing_npub_owner_noise_key = Some([9; 32]);
    assert_eq!(bound(&input), (true, false));
    input.local_noise_public_key = p.noise;
    assert_eq!(
        reason(&input),
        Some(FavoriteControlRejectReason::SelfSender)
    );
}

#[test]
fn an_unproven_channel_cannot_rebind_a_known_contact() {
    let p = peer(1);
    let other = peer(2);
    let ok = UnauthenticatedBindingContext {
        stores_loaded: true,
        local_noise_public_key: [0xEE; 32],
        candidate_noise_public_key: p.noise,
        candidate_signing_public_key: p.ed,
        candidate_nostr_npub: p.npub.clone(),
        has_verified_ed25519_binding: false,
        existing_npub_owner_noise_key: Some(p.noise),
        existing_stored_nostr_pubkey_for_noise_key: None,
        is_locally_known_contact: false,
        pinned_signing_key: Some(p.ed),
        authenticated_noise_signing_key: None,
    };
    let allowed = |change: &dyn Fn(&mut UnauthenticatedBindingContext)| {
        let mut c = ok.clone();
        change(&mut c);
        can_bind_nostr_identity_from_unauthenticated_channel(&c)
    };
    assert!(allowed(&|_| {}));
    assert!(!allowed(&|c| c.stores_loaded = false));
    assert!(!allowed(&|c| c.local_noise_public_key = p.noise));
    assert!(!allowed(&|c| c.candidate_nostr_npub = "junk".into()));
    assert!(!allowed(
        &|c| c.existing_npub_owner_noise_key = Some(other.noise)
    ));
    assert!(!allowed(&|c| c.pinned_signing_key = Some(other.ed)));
    assert!(!allowed(
        &|c| c.authenticated_noise_signing_key = Some(other.ed)
    ));
    let stored = |v: &str| Some(v.to_string());
    assert!(!allowed(&|c| c
        .existing_stored_nostr_pubkey_for_noise_key =
        stored(&other.npub)));
    assert!(!allowed(&|c| c
        .existing_stored_nostr_pubkey_for_noise_key =
        stored("junk")));
    assert!(allowed(
        &|c| c.existing_stored_nostr_pubkey_for_noise_key = stored(&p.hex)
    ));
    assert!(!allowed(&|c| c.is_locally_known_contact = true));
    assert!(allowed(&|c| {
        c.is_locally_known_contact = true;
        c.has_verified_ed25519_binding = true;
        c.authenticated_noise_signing_key = Some(p.ed);
    }));
}

#[test]
fn the_favorites_store_keeps_one_owner_per_nostr_key() {
    let (a, b) = (peer(1), peer(2));
    let mut s = FavoritesStore::new();
    assert!(s.is_empty());
    s.add_favorite(a.noise, "ann", None, 1);
    s.add_favorite(b.noise, "Unknown", Some(&b.npub), 1);
    assert!(!s.update_nostr_public_key(&a.noise, "junk", 2));
    assert!(!s.update_nostr_public_key(&a.noise, &b.npub, 2));
    assert!(!s.update_nostr_public_key(&[5; 32], &a.npub, 2));
    assert!(s.update_nostr_public_key(&a.noise, &a.hex, 2));
    assert!(s.update_nostr_public_key(&a.noise, &a.npub, 3));
    assert_eq!(
        s.find_by_nostr_pubkey(&a.npub).unwrap().peer_nickname,
        "ann"
    );
    assert_eq!(s.our_favorites().len(), 2);
    assert!(s.mutual_favorites().is_empty() && !s.is_mutual(&a.noise));
    s.establish_mutual_favorite(a.noise, "", None, 4);
    assert!(s.is_mutual(&a.noise));
    assert_eq!(s.mutual_favorites()[0].peer_nickname, "ann");

    s.remove_favorite(&a.noise, 5);
    assert!(s.get(&a.noise).is_some() && !s.is_favorite(&a.noise));
    let gone = s.update_peer_favorited_us(a.noise, false, None, None, 6);
    assert!(gone.state_changed && gone.relationship.is_none() && s.get(&a.noise).is_none());
    assert!(s.clear_relationship(&b.noise).is_some());
    assert!(s.clear_relationship(&b.noise).is_none());
}

#[test]
fn duplicate_saved_favorites_merge_into_the_newest() {
    let p = peer(1);
    let row = |nick: &str, npub: &str, fav: bool, them: bool, first: i64, last: i64| {
        format!(
            r#"{{"peer_noise_public_key_hex":"{}","peer_nostr_public_key":{npub},"peer_nickname":"{nick}","is_favorite":{fav},"they_favorited_us":{them},"favorited_at_ms":{first},"last_updated_ms":{last}}}"#,
            hex::encode(p.noise)
        )
    };
    let npub = format!("\"{}\"", p.npub);
    let newer = row("Unknown", "null", false, true, 20, 30);
    let older = row("ann", &npub, true, false, 10, 15);
    for rows in [[&newer, &older], [&older, &newer]] {
        let s = FavoritesStore::from_json(&format!("[{},{}]", rows[0], rows[1])).unwrap();
        let all = s.all();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].peer_nickname, "ann");
        assert_eq!(
            all[0].peer_nostr_public_key.as_deref(),
            Some(p.npub.as_str())
        );
        assert!(all[0].is_favorite && all[0].they_favorited_us);
        assert_eq!((all[0].favorited_at_ms, all[0].last_updated_ms), (10, 30));
        let again = FavoritesStore::from_json(&s.to_json().unwrap()).unwrap();
        assert_eq!(again.all(), all);
    }
    assert!(FavoritesStore::from_json("{").is_err());
}

#[test]
fn waiting_favorite_notices_are_sent_only_as_the_identity_that_wrote_them() {
    let (me, other) = (peer(1), peer(2));
    let mut q = FavoriteNotificationQueue::new();
    q.enqueue(" ", true, None, None, None);
    assert!(q.is_empty());
    q.enqueue("peer-b", true, None, Some(&me.hex), Some("signed"));
    q.enqueue("peer-a", false, None, None, Some("dropped"));
    q.enqueue("peer-c", true, None, Some(&other.hex), None);
    let ready = q.take_all_ready(None);
    assert_eq!(ready.len(), 1);
    assert!(ready[0].peer_id == "peer-a" && ready[0].custom_favorite_payload.is_none());
    assert_eq!(q.len(), 2);
    let ready = q.take_all_ready(Some(&me.npub));
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].custom_favorite_payload.as_deref(), Some("signed"));
    assert!(q.is_empty());

    q.enqueue(
        "peer-b",
        true,
        Some(&me.npub),
        Some(&me.hex),
        Some("signed"),
    );
    q.enqueue("peer-b", true, None, Some(&me.hex), None);
    let kept = q.peek_for_peer("PEER-B").unwrap();
    assert_eq!(kept.custom_favorite_payload.as_deref(), Some("signed"));
    assert_eq!(kept.cached_nostr_npub.as_deref(), Some(me.npub.as_str()));
    assert!(q.take_ready_for_peer("peer-b", None).is_none());
    assert_eq!(q.prune_mismatched_sender("junk"), 0);
    assert_eq!(q.prune_mismatched_sender(&other.hex), 1);
    q.enqueue("peer-b", true, None, None, None);
    assert_eq!(q.peek_all().len(), 1);
    assert!(q.cancel("peer-b") && !q.cancel("peer-b"));
}
