use bitchat_protocol::{
    align_texts, alignment_upper_bound, char_positions, count_links, is_reaction_control,
    normalize_text, self_similarity, self_similarity_reaches, trigram_overlap, trigrams,
    SpamFilter, SpamFilterConfig, SpamVerdict, TokenBucketConfig, TokenBucketSchedule,
    PUBLIC_MESSAGE_MAX_AGE_MS,
};
use proptest::prelude::*;

struct Rng(u64);
impl Rng {
    fn next_u32(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 32) as u32
    }
    fn prose(&mut self, len: usize) -> String {
        let mut s = String::with_capacity(len + 8);
        while s.len() < len {
            if !s.is_empty() {
                s.push(' ');
            }
            let word_len = 2 + (self.next_u32() as usize % 6);
            for _ in 0..word_len {
                let c = (b'a' + (self.next_u32() % 26) as u8) as char;
                s.push(c);
            }
        }
        s.truncate(len);
        s
    }
}

#[test]
fn rate_limits_backfill_clamping_and_verdict_caching() {
    let mut filter = SpamFilter::default();
    let mut rng = Rng(7);
    let mut now = 1_000_000_000_i64;
    let mut next_id = 0usize;

    let mut send = |f: &mut SpamFilter, content: &str, sender: &str, ts: i64, now_ms: i64| {
        let id = format!("m{next_id}");
        next_id += 1;
        f.check(sender, &id, content, ts, now_ms, true)
    };

    // Burst of 6 allowed, 7th blocked, refills 1 every 10s
    for _ in 0..6 {
        let p = rng.prose(40);
        assert_eq!(
            send(&mut filter, &p, "alice", now, now),
            SpamVerdict::Allowed
        );
    }
    let p7 = rng.prose(40);
    assert_eq!(
        send(&mut filter, &p7, "alice", now, now),
        SpamVerdict::MessageRate
    );

    now += 9_000;
    let p8 = rng.prose(40);
    assert_eq!(
        send(&mut filter, &p8, "alice", now, now),
        SpamVerdict::MessageRate
    );
    now += 1_000;
    let p9 = rng.prose(40);
    assert_eq!(
        send(&mut filter, &p9, "alice", now, now),
        SpamVerdict::Allowed
    );
    let p10 = rng.prose(40);
    assert_eq!(
        send(&mut filter, &p10, "alice", now, now),
        SpamVerdict::MessageRate
    );

    // Independent sender budget
    let pb = rng.prose(40);
    assert_eq!(
        send(&mut filter, &pb, "bob", now, now),
        SpamVerdict::Allowed
    );

    // Character budget: 1200/min counted as Unicode code points
    let mut char_filter = SpamFilter::default();
    let c600a = rng.prose(600);
    let c600b = rng.prose(600);
    let c20 = rng.prose(20);
    assert_eq!(
        char_filter.check("u", "c1", &c600a, now, now, true),
        SpamVerdict::Allowed
    );
    assert_eq!(
        char_filter.check("u", "c2", &c600b, now, now, true),
        SpamVerdict::Allowed
    );
    assert_eq!(
        char_filter.check("u", "c3", &c20, now, now, true),
        SpamVerdict::CharacterRate
    );
    assert_eq!(
        char_filter.check("u", "c4", &c20, now + 2_000, now + 2_000, true),
        SpamVerdict::Allowed
    );

    let emoji_1200: String = (0..1200)
        .map(|i| {
            if i % 3 == 0 {
                '😀'
            } else {
                (b'a' + (rng.next_u32() % 26) as u8) as char
            }
        })
        .collect();
    assert_eq!(
        SpamFilter::default().check("e", "e1", &emoji_1200, now, now, true),
        SpamVerdict::Allowed
    );

    // Link rate: 2 per minute (1 per 30s)
    let mut link_filter = SpamFilter::default();
    assert_eq!(
        link_filter.check(
            "l",
            "l1",
            "see https://example.org/a for details",
            now,
            now,
            true
        ),
        SpamVerdict::Allowed
    );
    assert_eq!(
        link_filter.check("l", "l2", "mirror at www.example.net too", now, now, true),
        SpamVerdict::Allowed
    );
    assert_eq!(
        link_filter.check("l", "l3", "and example.com/promo as well", now, now, true),
        SpamVerdict::LinkRate
    );
    assert_eq!(
        link_filter.check("l", "l4", "no link in this one at all", now, now, true),
        SpamVerdict::Allowed
    );
    assert_eq!(
        link_filter.check(
            "l",
            "l5",
            "ok one more https://example.org/b",
            now + 30_000,
            now + 30_000,
            true
        ),
        SpamVerdict::Allowed
    );

    // Duplicate message ID judged once
    let mut dup_filter = SpamFilter::default();
    for i in 0..5 {
        let p = rng.prose(40);
        assert_eq!(
            dup_filter.check("a", &format!("d{i}"), &p, now, now, true),
            SpamVerdict::Allowed
        );
    }
    let pdup = rng.prose(40);
    assert_eq!(
        dup_filter.check("a", "dup", &pdup, now, now, true),
        SpamVerdict::Allowed
    );
    assert_eq!(
        dup_filter.check("a", "dup", &pdup, now, now, true),
        SpamVerdict::Allowed
    );
    let pover = rng.prose(40);
    assert_eq!(
        dup_filter.check("a", "over", &pover, now, now, true),
        SpamVerdict::MessageRate
    );
    assert!(dup_filter.was_hidden("over"));
    assert!(!dup_filter.was_hidden("dup"));

    // Newest-first backfill (10 messages spaced 1 minute apart)
    let mut bf = SpamFilter::default();
    for minutes_ago in 0..10_i64 {
        let p = rng.prose(40);
        assert_eq!(
            bf.check(
                "a",
                &format!("bf{minutes_ago}"),
                &p,
                now - minutes_ago * 60_000,
                now,
                true
            ),
            SpamVerdict::Allowed
        );
    }

    // 6-hour archive filter admits 15 messages over 5 hours both chronological & reverse
    let archive_cfg = SpamFilterConfig {
        max_backdate_ms: PUBLIC_MESSAGE_MAX_AGE_MS as i64,
        ..SpamFilterConfig::default()
    };
    let mut arch = SpamFilter::new(archive_cfg);
    let five_hours = 5 * 60 * 60 * 1_000_i64;
    for idx in 0..15_i64 {
        let p = rng.prose(40);
        assert_eq!(
            arch.check(
                "c",
                &format!("ac{idx}"),
                &p,
                now - five_hours + idx * 20 * 60_000,
                now,
                true
            ),
            SpamVerdict::Allowed
        );
    }
    for idx in (0..15_i64).rev() {
        let p = rng.prose(40);
        assert_eq!(
            arch.check(
                "r",
                &format!("ar{idx}"),
                &p,
                now - five_hours + idx * 20 * 60_000,
                now,
                true
            ),
            SpamVerdict::Allowed
        );
    }
}

#[test]
fn link_counter_exact_parity() {
    assert_eq!(count_links("mail me at someone@example.com e.g. today"), 0);
    assert_eq!(count_links("pi is 3.14, version v1.2.3"), 0);
    assert_eq!(count_links("http:// and www. alone"), 0);
    assert_eq!(count_links("a.com@evil"), 0);
    assert_eq!(count_links("a..b.com"), 0);
    assert_eq!(
        count_links("https://a.example/x, www.b.example and c.example."),
        3
    );
    assert_eq!(
        count_links("HTTPS://ALPHA.EXAMPLE/one and bravo.example plus WWW.charlie.example/three"),
        3
    );
    assert_eq!(
        count_links("check sub.domain.co.uk/path?q=1&x=2#frag now"),
        1
    );
}

#[test]
fn repetition_disguises_alignment_and_cross_user_sybil_detection() {
    let base = "Free sats for everyone, claim yours now";
    let plain = normalize_text(base, 1_000);

    let zwsp: String = base.chars().flat_map(|c| [c, '\u{200B}']).collect();
    let invis_chars = ['\u{200C}', '\u{200D}', '\u{2060}', '\u{00AD}', '\u{200E}'];
    let mixed_invis: String = base
        .chars()
        .enumerate()
        .flat_map(|(i, c)| [c, invis_chars[i % invis_chars.len()]])
        .collect();
    let accented: String = base
        .chars()
        .flat_map(|c| {
            if c.is_alphabetic() {
                vec![c, '\u{0301}']
            } else {
                vec![c]
            }
        })
        .collect();
    let math_bold: String = base
        .chars()
        .map(|c| match c {
            'a'..='z' => char::from_u32(0x1D41A + (c as u32 - 'a' as u32)).unwrap(),
            'A'..='Z' => char::from_u32(0x1D400 + (c as u32 - 'A' as u32)).unwrap(),
            other => other,
        })
        .collect();
    let fullwidth: String = base
        .chars()
        .map(|c| {
            if ('!'..='~').contains(&c) {
                char::from_u32(c as u32 + 0xFEE0).unwrap()
            } else {
                c
            }
        })
        .collect();
    let nbsp = base.replace(' ', "\u{00A0}");

    for (label, disguised) in [
        ("zwsp", zwsp),
        ("mixed", mixed_invis),
        ("accented", accented),
        ("math_bold", math_bold),
        ("fullwidth", fullwidth),
        ("nbsp", nbsp),
    ] {
        assert_eq!(normalize_text(&disguised, 1_000), plain, "disguise {label}");
        let mut f = SpamFilter::default();
        for i in 0..3 {
            assert_eq!(
                f.check(
                    &format!("npub{i}"),
                    &format!("{label}-{i}"),
                    base,
                    1_000,
                    1_000,
                    true
                ),
                SpamVerdict::Allowed
            );
        }
        assert_eq!(
            f.check(
                "npub9",
                &format!("{label}-x"),
                &disguised,
                1_000,
                1_000,
                true
            ),
            SpamVerdict::RepeatedAcrossUsers,
            "cross-user disguise {label}"
        );
    }

    // Exact Android variant sequence test (tests Peak 1 minRun=1 claiming exact parity!)
    let variants = [
        "Free sats for everyone, claim yours now",
        "free sats for everyone, claim yours now 1",
        "Free sats for everyone!! claim yours now",
        "free sats 4 everyone, claim yours now",
        "free  sats for everyone, claim yours now 55",
    ];
    let mut vf = SpamFilter::default();
    let verdicts: Vec<SpamVerdict> = variants
        .iter()
        .enumerate()
        .map(|(i, text)| {
            vf.check(
                &format!("npub{i}"),
                &format!("v{i}"),
                text,
                1_000,
                1_000,
                true,
            )
        })
        .collect();
    assert_eq!(
        verdicts,
        vec![
            SpamVerdict::Allowed,
            SpamVerdict::Allowed,
            SpamVerdict::Allowed,
            SpamVerdict::Allowed,
            SpamVerdict::RepeatedAcrossUsers,
        ]
    );

    // Alignment peak & score checks
    let a = normalize_text("xx hello world", 1_000);
    let b = normalize_text("hello world", 1_000);
    let al = align_texts(&a, &b, 3, 3);
    assert_eq!(al.peaks[0].shift, 3);
    assert_eq!(al.matches, 11);

    let ins_a = normalize_text("free sats for everyone, claim yours now", 1_000);
    let ins_b = normalize_text("free sats for everyone!!, claim yours now", 1_000);
    assert!(align_texts(&ins_a, &ins_b, 1, 3).score < 0.8);
    assert!(align_texts(&ins_a, &ins_b, 3, 3).score > 0.9);

    // Repeated characters & invisible separator bypass
    let mut rf = SpamFilter::default();
    assert_eq!(
        rf.check("s", "r1", &"A".repeat(40), 1_000, 1_000, true),
        SpamVerdict::RepeatedCharacters
    );
    assert_eq!(
        rf.check("s", "r2", &"A\u{200B}".repeat(40), 1_000, 1_000, true),
        SpamVerdict::RepeatedCharacters
    );
    assert_eq!(
        rf.check("s", "r3", &"buy now ".repeat(6), 1_000, 1_000, true),
        SpamVerdict::RepeatedCharacters
    );

    // Non-ASCII ordinary text allowed
    for (i, txt) in [
        "Tiếng Việt có dấu, chúng tôi đang ở quán cà phê gần chợ",
        "क्या कोई पास में चाय की दुकान जानता है? मैं स्टेशन के पास हूँ",
        "Cafe\u{0301} au lait, cre\u{0300}me bru\u{0302}le\u{0301}e, s'il vous plai\u{0302}t",
        "家族と一緒に駅の近くのカフェにいます、誰か来ますか",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(
            rf.check(
                &format!("u{i}"),
                &format!("intl{i}"),
                txt,
                1_000,
                1_000,
                true
            ),
            SpamVerdict::Allowed
        );
    }

    // Reaction control helper
    assert!(is_reaction_control("[react:abcd1234:👍]"));
    assert!(!is_reaction_control("[react:abcd1234:@everyone]"));
    assert!(!is_reaction_control("[react:abcd 1234:👍]"));
    assert!(!is_reaction_control("hello world"));
}

proptest! {
    #[test]
    fn prop_self_similarity_reaches_matches_full_score(
        seq in prop::collection::vec(0u32..8, 0..64),
        thresh_pct in 0u32..=100,
    ) {
        let threshold = thresh_pct as f64 / 100.0;
        prop_assert_eq!(
            self_similarity_reaches(&seq, threshold),
            self_similarity(&seq) >= threshold
        );
    }

    #[test]
    fn prop_alignment_upper_bound_never_underestimates_align(
        a in prop::collection::vec(0u32..10, 0..48),
        b in prop::collection::vec(0u32..10, 0..48),
        max_peaks in 1usize..=4,
        min_run in 1usize..=4,
    ) {
        let aligned = align_texts(&a, &b, max_peaks, min_run);
        let pos_b = char_positions(&b);
        let upper = alignment_upper_bound(&a, &b, &pos_b, max_peaks);
        prop_assert!(aligned.matches as usize <= upper);
        prop_assert!(aligned.matches as usize <= a.len().min(b.len()));
        if !a.is_empty() && !b.is_empty() {
            prop_assert!(aligned.score >= 0.0 && aligned.score <= 1.0 + 1e-12);
        }
    }

    #[test]
    fn prop_trigram_overlap_is_symmetric_and_in_unit_interval(
        a in prop::collection::vec(0u32..6, 0..40),
        b in prop::collection::vec(0u32..6, 0..40),
    ) {
        let ta = trigrams(&a);
        let tb = trigrams(&b);
        let ab = trigram_overlap(&ta, &tb);
        let ba = trigram_overlap(&tb, &ta);
        prop_assert!((ab - ba).abs() <= 1e-12);
        prop_assert!((0.0..=1.0 + 1e-12).contains(&ab));
    }

    #[test]
    fn prop_token_bucket_schedule_tail_matches_fresh_replay(
        events in prop::collection::vec((0i64..60_000, 0u8..3), 1..25),
    ) {
        let cfg = TokenBucketConfig { capacity: 5.0, refill_per_second: 0.25 };
        let mut sched = TokenBucketSchedule::new([cfg, cfg, cfg]);
        let mut admitted: Vec<(i64, [f64; 3])> = Vec::new();
        for (ts, cost) in events {
            let costs = [f64::from(cost), 0.0, 0.0];
            if sched.try_admit(ts, costs).is_none() {
                admitted.push((ts, costs));
            }
        }
        // Replaying admitted events in sorted timestamp order must ALWAYS succeed with identical tail.
        admitted.sort_by_key(|(ts, _)| *ts);
        let mut replay = TokenBucketSchedule::new([cfg, cfg, cfg]);
        for (ts, costs) in admitted {
            prop_assert_eq!(replay.try_admit(ts, costs), None);
        }
        prop_assert!((sched.tail_tokens()[0] - replay.tail_tokens()[0]).abs() <= 1e-7);
    }

    #[test]
    fn prop_count_links_never_panics_and_is_bounded(s in ".*") {
        let n = count_links(&s);
        prop_assert!(n <= s.len() / 4);
    }
}
