//! Home feed (saved places and followed authors) and push classification.

use std::collections::{BTreeMap, HashMap, HashSet};

use bitchat_nostr::{
    contains_cashu_bearer_token, create_public_text_note, decrypt_and_classify_push_gift_wrap,
    encode_pm_for_nostr, generate_keypair, nip44, parse_public_text_note,
    push_registration_needs_refresh, sanitize_push_preview, HomeFeedScope, HomeFeedSession,
    MergedFollowContact, NostrEvent, NostrFollowsRegistry, NostrProfileCache, PlaceFeedFilter,
    PlaceFeedMediaAttachment, PlaceFeedPost, PlaceFeedSort, PlaceFeedThreadReference,
};

const NOW: i64 = 1_700_000_000;

fn id(n: u64) -> String {
    format!("{n:064x}")
}

fn note(n: u64, author: u64, at: i64, tags: &[&[&str]]) -> NostrEvent {
    let tags = tags
        .iter()
        .map(|t| t.iter().map(|s| s.to_string()).collect())
        .collect();
    let mut e = NostrEvent::new(id(author), at, 1, tags, format!("note {n}"));
    e.id = id(n);
    e
}

fn post(n: u64, author: u64, at: i64) -> PlaceFeedPost {
    parse_public_text_note(&note(n, author, at, &[&["g", "u4pruy"]]), NOW).unwrap()
}

fn listed(s: &HomeFeedSession, scope: HomeFeedScope, blocked: &[String]) -> Vec<String> {
    s.filtered_items(
        scope,
        PlaceFeedSort::Latest,
        PlaceFeedFilter::All,
        "",
        &HashMap::new(),
        &HashMap::from([(id(1), 3)]),
        &HashSet::new(),
        blocked,
    )
    .into_iter()
    .map(|i| i.note.id)
    .collect()
}

#[test]
fn public_note_carries_its_thread_nickname_and_attachments() {
    let kp = generate_keypair().unwrap();
    let attachment = PlaceFeedMediaAttachment {
        url: "https://media.example.com/a.jpg".into(),
        mime_type: "image/jpeg".into(),
        sha256_hex: id(5),
        size_bytes: Some(10),
        dimensions: Some("4x3".into()),
    };
    let thread = PlaceFeedThreadReference {
        root_event_id: id(1),
        reply_event_id: Some(id(2)),
        reply_author_pubkey: Some(id(3)),
    };
    let e = create_public_text_note(
        "hello",
        &kp.private_key_hex,
        Some(" ann "),
        Some(NOW + 60),
        Some(&thread),
        std::slice::from_ref(&attachment),
        NOW,
    )
    .unwrap();
    assert!(e.verify_signature());
    let parsed = parse_public_text_note(&e, NOW).unwrap();
    assert_eq!(parsed.nickname.as_deref(), Some("ann"));
    assert_eq!(parsed.root_event_id, Some(id(1)));
    assert_eq!(parsed.reply_to_event_id, Some(id(2)));
    assert_eq!(parsed.attachments, vec![attachment]);
    assert!(parse_public_text_note(&e, NOW + 60).is_none());
}

#[test]
fn sources_are_normalized_and_changed_follows_drop_old_notes() {
    let mut s = HomeFeedSession::new();
    let by_cell = BTreeMap::from([
        ("U4PRUY".to_string(), vec![id(9), id(9), id(50)]),
        ("not a cell".to_string(), vec![id(9)]),
        ("ezs42".to_string(), vec![id(50)]),
    ]);
    let bookmarks = ["U4PRUY".to_string(), "u4pruy".into(), "bad cell".into()];
    let follows = [id(9), id(9), "junk".into()];
    let plan = s.update_sources(&bookmarks, &follows, &by_cell, Some(&id(7)));
    assert_eq!(plan.bookmarks, vec!["u4pruy".to_string()]);
    assert_eq!(plan.default_relay_authors, vec![id(9), id(7)]);
    assert_eq!(
        plan.geo_follow_authors,
        BTreeMap::from([("u4pruy".to_string(), vec![id(9)])])
    );
    assert!(s.ingest_following_event(&note(1, 9, NOW, &[]), NOW));
    s.update_sources(&bookmarks, &follows, &by_cell, Some(&id(7)));
    assert_eq!(s.rebuild_items(&[], NOW).items.len(), 1);
    s.update_sources(&bookmarks, &[], &by_cell, Some(&id(7)));
    assert!(s.rebuild_items(&[], NOW).items.is_empty());
}

#[test]
fn saved_place_and_followed_notes_merge_filter_and_reset() {
    let mut s = HomeFeedSession::new();
    s.update_sources(&["u4pruy".into()], &[id(9)], &BTreeMap::new(), None);
    let in_place = note(1, 9, NOW - 1, &[&["g", "u4pruy"]]);
    assert!(s.ingest_following_event(&in_place, NOW));
    assert!(!s.ingest_following_event(&in_place, NOW));
    assert!(s.ingest_following_event(&note(2, 9, NOW - 2, &[]), NOW));
    let root = id(1);
    assert!(s.ingest_following_event(&note(3, 9, NOW, &[&["e", &root, "", "root"]]), NOW));
    assert_eq!(s.following_replies_for(&root).len(), 1);

    let places = [(
        "u4pruy".to_string(),
        vec![post(1, 9, NOW - 1), post(4, 8, NOW - 3)],
    )];
    let out = s.rebuild_items(&places, NOW);
    // Only followed authors' profiles are asked for, and only once.
    assert_eq!(out.profile_fetch_batches, vec![vec![id(9)]]);
    assert!(s
        .rebuild_items(&places, NOW)
        .profile_fetch_batches
        .is_empty());

    assert_eq!(
        listed(&s, HomeFeedScope::All, &[]),
        vec![id(1), id(2), id(4)]
    );
    assert_eq!(
        listed(&s, HomeFeedScope::SavedPlaces, &[]),
        vec![id(1), id(4)]
    );
    assert_eq!(
        listed(&s, HomeFeedScope::Following, &[]),
        vec![id(1), id(2)]
    );
    assert_eq!(listed(&s, HomeFeedScope::All, &[id(9)]), vec![id(4)]);

    s.mark_deleted(&id(2));
    assert!(!s.ingest_following_event(&note(2, 9, NOW, &[]), NOW));
    s.rebuild_items(&places, NOW);
    assert_eq!(listed(&s, HomeFeedScope::Following, &[]), vec![id(1)]);
    s.reset_for_panic();
    assert!(s.items().is_empty() && s.following_replies_for(&root).is_empty());
}

#[test]
fn followed_notes_expire_and_stay_bounded() {
    let mut s = HomeFeedSession::new();
    let exp = (NOW + 5).to_string();
    let root = id(1);
    assert!(s.ingest_following_event(&note(1, 9, NOW, &[&["expiration", &exp]]), NOW));
    let reply_tags: &[&[&str]] = &[&["expiration", &exp], &["e", &root, "", "root"]];
    assert!(s.ingest_following_event(&note(2, 9, NOW, reply_tags), NOW));
    assert_eq!(s.prune_expired_following_notes(NOW + 4), 0);
    assert_eq!(s.prune_expired_following_notes(NOW + 5), 2);
    assert!(s.following_replies_for(&root).is_empty());

    for n in 0..1_200 {
        assert!(s.ingest_following_event(&note(100 + n, 9, NOW - n as i64, &[]), NOW));
    }
    assert!(s.rebuild_items(&[], NOW).items.len() < 1_200);
    for n in 0..150 {
        let tags: &[&[&str]] = &[&["e", &root, "", "root"]];
        assert!(s.ingest_following_event(&note(5_000 + n, 9, NOW + n as i64, tags), NOW));
    }
    let thread = s.following_replies_for(&root);
    assert_eq!((thread.len(), thread[0].id.clone()), (100, id(5_050)));
    for n in 0..1_000 {
        let r = id(10_000 + n);
        let tags: &[&[&str]] = &[&["e", &r, "", "root"]];
        assert!(s.ingest_following_event(&note(20_000 + n, 9, NOW, tags), NOW));
    }
}

#[test]
fn follows_keep_aliases_cells_and_favorites() {
    let mut f = NostrFollowsRegistry::new();
    assert!(!f.follow("junk", None, None, NOW));
    assert!(f.follow(&id(9), None, Some("U4PRUY"), NOW));
    assert!(f.follow(&id(9), Some(" ann "), Some("ezs42"), NOW));
    assert!(!f.record_source_geohash("u4pruy", &id(9)));
    assert!(f.record_source_geohash("u4pruz", &id(9)));
    assert!(!f.record_source_geohash("u4pruz", &id(8)));
    assert!(!f.record_source_geohash("u4pruz", "junk"));
    assert_eq!(f.local_alias(&id(9)), Some("ann"));
    assert_eq!(f.followed_pubkeys_by_geohash()["ezs42"], vec![id(9)]);
    let contact = MergedFollowContact {
        nostr_pubkey: id(5),
        nickname: Some("eve".into()),
    };
    f.refresh_merged_follows(std::slice::from_ref(&contact));
    assert_eq!(f.all_followed_pubkeys(), [id(5), id(9)]);
    assert!(f.is_following(&id(5)) && !f.is_explicitly_following(&id(5)));
    assert_eq!(f.local_alias(&id(5)), Some("eve"));
    assert!(f.unfollow(&id(9)) && !f.unfollow(&id(9)));
    f.clear_explicit_follows(&[contact]);
    assert!(f.explicit_follows().is_empty() && f.is_following(&id(5)));
    f.reset_for_panic();
    assert!(!f.is_following(&id(5)));
}

#[test]
fn profiles_missed_while_offline_are_asked_for_again() {
    let mut c = NostrProfileCache::new();
    assert_eq!(c.plan_fetch_batch(&[id(1), id(1), id(2)], NOW).len(), 2);
    assert!(c.plan_fetch_batch(&[id(1)], NOW + 1).is_empty());
    assert!(c.drain_retry_batches(NOW).is_empty());
    c.record_offline_eose(&[id(1), id(2)], &HashSet::from([id(2)]));
    assert_eq!(c.drain_retry_batches(NOW + 1), vec![vec![id(1)]]);
    let mut e = NostrEvent::new(id(1), NOW, 0, vec![], r#"{"name":"ann"}"#);
    assert!(c.ingest_metadata_event(&e, NOW));
    e.created_at -= 1;
    assert!(!c.ingest_metadata_event(&e, NOW));
    assert_eq!(c.display_name(&id(1), None), "ann");
    assert_eq!(c.display_name(&id(2), Some(" bob ")), "bob");
    assert_eq!(c.display_name(&id(2), Some("  ")), "anon");
    c.reset_for_panic();
    assert!(c.is_empty());
}

#[test]
fn registration_refreshes_when_the_gateway_or_clock_changes() {
    let gw = "https://push.example.com";
    let week = 7 * 24 * 60 * 60;
    assert!(push_registration_needs_refresh("", gw, Some(NOW), NOW));
    assert!(push_registration_needs_refresh(
        gw,
        "https://b.example.com",
        Some(NOW),
        NOW
    ));
    assert!(push_registration_needs_refresh(gw, gw, None, NOW));
    assert!(push_registration_needs_refresh(gw, gw, Some(NOW + 1), NOW));
    assert!(push_registration_needs_refresh(
        gw,
        gw,
        Some(NOW - week),
        NOW
    ));
    assert!(!push_registration_needs_refresh(
        gw,
        gw,
        Some(NOW - week + 1),
        NOW
    ));
}

#[test]
fn ecash_is_found_in_links_schemes_and_escaped_text() {
    let body = "eyJ0b2tlbiI6W10";
    for text in [
        format!("cashuA{body}"),
        format!("take (cashuA{body})."),
        format!("cashu:cashuB{body}"),
        format!("CASHU://cashuA{body}"),
        format!("cashu:%63ashuA{body}"),
        format!("https://wallet.example.com/#token=cashuA{body}"),
        format!("https://wallet.example.com/?t=%63ashuA{body}"),
        format!("token=cashuA{body}"),
    ] {
        assert!(contains_cashu_bearer_token(&text), "{text}");
        assert_eq!(sanitize_push_preview(&text), "Cashu ecash");
    }
    for text in [
        "cashuA short",
        "https://wallet.example.com/cashuAeyJ0b2tlbiI6",
        "https://wallet.example.com/?t=%6",
        "cashu:%zzashuAeyJ0b2tlbiI6",
        "xcashuAeyJ0b2tlbiI6W10",
        "cashu://nothing-here-at-all",
        "%63 and more words",
    ] {
        assert!(!contains_cashu_bearer_token(text), "{text}");
    }
}

struct Pair {
    sender_priv: String,
    sender_pub: String,
    recipient_priv: String,
    recipient_pub: String,
}

impl Pair {
    fn new() -> Self {
        let (s, r) = (generate_keypair().unwrap(), generate_keypair().unwrap());
        Self {
            sender_priv: s.private_key_hex.clone(),
            sender_pub: s.public_key_hex.clone(),
            recipient_priv: r.private_key_hex.clone(),
            recipient_pub: r.public_key_hex.clone(),
        }
    }

    fn key(hex_key: &str) -> [u8; 32] {
        hex::decode(hex_key).unwrap().try_into().unwrap()
    }

    /// Wraps `rumor` the way a sender does and classifies it as the recipient's push extension.
    fn classify(&self, rumor: &NostrEvent) -> Option<bitchat_nostr::DecryptedPushDm> {
        let recipient = Self::key(&self.recipient_pub);
        let sender = Self::key(&self.sender_priv);
        let conv = nip44::conversation_key(&sender, &recipient).unwrap();
        let sealed = nip44::encrypt(&serde_json::to_string(rumor).unwrap(), &conv).unwrap();
        let seal = NostrEvent::new(self.sender_pub.clone(), NOW, 13, vec![], sealed)
            .sign(&sender)
            .unwrap();
        let eph = generate_keypair().unwrap();
        let conv = nip44::conversation_key(&Self::key(&eph.private_key_hex), &recipient).unwrap();
        let wrap = nip44::encrypt(&seal.to_json().unwrap(), &conv).unwrap();
        decrypt_and_classify_push_gift_wrap(&eph.public_key_hex, &wrap, &self.recipient_priv, NOW)
    }

    fn rumor(&self, content: &str) -> NostrEvent {
        let tags = vec![vec!["p".to_string(), self.recipient_pub.clone()]];
        NostrEvent::new(self.sender_pub.clone(), NOW, 14, tags, content)
    }
}

#[test]
fn push_messages_show_text_and_hide_control_messages() {
    let p = Pair::new();
    let plain = p.classify(&p.rumor("hi there")).unwrap();
    assert_eq!(plain.preview_text.as_deref(), Some("hi there"));
    assert_eq!(plain.sender_pubkey_hex, p.sender_pub);
    assert!(!plain.is_silent_control && !plain.is_bitchat_embedded);

    assert!(
        p.classify(&p.rumor("verify:abc"))
            .unwrap()
            .is_silent_control
    );
    let long = p.classify(&p.rumor(&"a".repeat(17_000))).unwrap();
    assert!(long.full_content.is_none() && long.preview_text.is_some());

    let peer = "0011223344556677";
    let pm = encode_pm_for_nostr(
        "secret plan",
        "mid-1",
        peer,
        peer,
        NOW as u64 * 1_000,
        false,
    )
    .unwrap();
    let pm = p.classify(&p.rumor(&pm)).unwrap();
    assert_eq!(pm.preview_text.as_deref(), Some("secret plan"));
    assert_eq!(pm.embedded_message_id.as_deref(), Some("mid-1"));
    assert!(pm.is_bitchat_embedded);
    let fav = encode_pm_for_nostr(
        "[FAVORITED]",
        "mid-2",
        peer,
        peer,
        NOW as u64 * 1_000,
        false,
    )
    .unwrap();
    assert!(p.classify(&p.rumor(&fav)).unwrap().is_silent_control);
    assert!(
        p.classify(&p.rumor("bitchat1:junk"))
            .unwrap()
            .is_silent_control
    );
}

#[test]
fn stale_push_messages_are_silent_and_forged_ones_are_refused() {
    let p = Pair::new();
    let mut old = p.rumor("late");
    old.created_at = NOW - 3 * 86_400;
    let old = p.classify(&old).unwrap();
    assert!(old.is_silent_control && old.preview_text.is_none());

    let mut future = p.rumor("x");
    future.created_at = NOW + 901;
    let mut other_author = p.rumor("x");
    other_author.pubkey = id(5);
    let mut wrong_kind = p.rumor("x");
    wrong_kind.kind = 1;
    let mut wrong_id = p.rumor("x");
    wrong_id.id = id(6);
    let mut not_for_us = p.rumor("x");
    not_for_us.tags = vec![vec!["p".into(), id(7)]];
    for bad in [future, other_author, wrong_kind, wrong_id, not_for_us] {
        assert!(p.classify(&bad).is_none(), "{bad:?}");
    }
    let key = &p.recipient_priv;
    assert!(decrypt_and_classify_push_gift_wrap(&id(3), "junk", key, NOW).is_none());
    let huge = "a".repeat(90_000);
    assert!(decrypt_and_classify_push_gift_wrap(&id(3), &huge, key, NOW).is_none());
}
