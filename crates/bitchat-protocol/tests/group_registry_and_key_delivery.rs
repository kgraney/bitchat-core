use bitchat_protocol::{
    GroupKeyAttempt, GroupKeyDeliveryTracker, GroupKeyRecipient, KeyAttemptGate, KeyAttemptOutcome,
    PendingKeyDeliveryKind, GROUP_KEY_DELIVERY_MAX_ATTEMPTS,
    GROUP_KEY_DELIVERY_MAX_REMEMBERED_REMOVALS,
};
use bitchat_wire::GroupMember;

#[test]
fn group_key_delivery_attempt_fsm_generation_fencing_exhaustion_and_removals() {
    let mut tracker = GroupKeyDeliveryTracker::new();
    let rec = GroupKeyRecipient {
        conversation_id: "group_11111111111111111111111111111111".into(),
        fingerprint: "a".repeat(64),
    };
    let attempt_v1 = GroupKeyAttempt {
        epoch: 1,
        key: [1; 32],
        kind: PendingKeyDeliveryKind::Invite,
        destination: "b".repeat(64),
    };

    // 1. Begin attempt, duplicate while in-flight blocked.
    let gen0 = tracker
        .begin_attempt(rec.clone(), attempt_v1.clone(), 1_000)
        .unwrap();
    assert_eq!(gen0, 0);
    assert_eq!(
        tracker.can_begin_attempt(&rec, &attempt_v1, 1_000),
        KeyAttemptGate::AlreadyInFlight
    );

    // 2. Wrong generation callback is ignored.
    assert_eq!(
        tracker.complete_attempt(&rec, gen0 + 1, &attempt_v1, true, true, true, 1_100),
        KeyAttemptOutcome::Ignored
    );

    // 3. Disconnect does NOT burn retry budget.
    assert_eq!(
        tracker.complete_attempt(&rec, gen0, &attempt_v1, false, true, false, 1_200),
        KeyAttemptOutcome::DisconnectedKeptPending
    );
    assert_eq!(
        tracker.can_begin_attempt(&rec, &attempt_v1, 1_200),
        KeyAttemptGate::Ready
    );

    // 4. Fail 8 times -> exponential backoff (15s, 30s, ..., 300s) then Exhausted.
    let mut now = 10_000u64;
    for expected_fail in 1..=GROUP_KEY_DELIVERY_MAX_ATTEMPTS {
        let g = tracker
            .begin_attempt(rec.clone(), attempt_v1.clone(), now)
            .unwrap();
        let outcome = tracker.complete_attempt(&rec, g, &attempt_v1, false, true, true, now);
        match outcome {
            KeyAttemptOutcome::Failed {
                failures,
                next_attempt_ms,
            } => {
                assert_eq!(failures, expected_fail);
                if expected_fail < GROUP_KEY_DELIVERY_MAX_ATTEMPTS {
                    let retry_at = next_attempt_ms.unwrap();
                    assert_eq!(tracker.next_retry_at_ms(), Some(retry_at));
                    assert_eq!(
                        tracker.can_begin_attempt(&rec, &attempt_v1, retry_at - 1),
                        KeyAttemptGate::Deferred {
                            retry_at_ms: retry_at
                        }
                    );
                    now = retry_at;
                } else {
                    assert_eq!(next_attempt_ms, None);
                    assert_eq!(
                        tracker.can_begin_attempt(&rec, &attempt_v1, now + 999_999),
                        KeyAttemptGate::Exhausted
                    );
                }
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    // 5. New Nostr destination evicts exhaustion immediately!
    let attempt_new_dest = GroupKeyAttempt {
        destination: "c".repeat(64),
        ..attempt_v1.clone()
    };
    assert_eq!(
        tracker.can_begin_attempt(&rec, &attempt_new_dest, now),
        KeyAttemptGate::Ready
    );

    // 6. Stale-owed completion returns StaleCleared and does not confirm pending clear.
    let g = tracker
        .begin_attempt(rec.clone(), attempt_new_dest.clone(), now)
        .unwrap();
    assert_eq!(
        tracker.complete_attempt(&rec, g, &attempt_new_dest, true, false, true, now + 10),
        KeyAttemptOutcome::StaleCleared
    );

    // 7. Relay disconnect advances generation and clears in-flight + retries.
    let g_before = tracker
        .begin_attempt(rec.clone(), attempt_new_dest.clone(), now + 20)
        .unwrap();
    let g_after = tracker.on_relay_disconnected();
    assert_eq!(g_after, g_before + 1);
    assert_eq!(
        tracker.complete_attempt(
            &rec,
            g_before,
            &attempt_new_dest,
            true,
            true,
            true,
            now + 30
        ),
        KeyAttemptOutcome::Ignored
    );
    assert_eq!(
        tracker.can_begin_attempt(&rec, &attempt_new_dest, now + 30),
        KeyAttemptGate::Ready
    );

    // 8. Remembered removals LRU cap = 256.
    for i in 0..(GROUP_KEY_DELIVERY_MAX_REMEMBERED_REMOVALS + 5) {
        let fp = format!("{:064x}", i);
        tracker.remember_removal(
            GroupKeyRecipient {
                conversation_id: rec.conversation_id.clone(),
                fingerprint: fp.clone(),
            },
            GroupMember {
                fingerprint: fp,
                signing_key: [(i & 0xFF) as u8; 32],
                nickname: format!("m{i}"),
                nostr_pubkey_hex: None,
            },
        );
    }
    // Oldest 5 evicted; newest retained.
    assert!(tracker
        .lookup_removed(&GroupKeyRecipient {
            conversation_id: rec.conversation_id.clone(),
            fingerprint: format!("{:064x}", 0),
        })
        .is_none());
    let newest_rec = GroupKeyRecipient {
        conversation_id: rec.conversation_id.clone(),
        fingerprint: format!("{:064x}", GROUP_KEY_DELIVERY_MAX_REMEMBERED_REMOVALS + 4),
    };
    assert!(tracker.lookup_removed(&newest_rec).is_some());
    assert!(tracker.forget_removed(&newest_rec));
    assert!(tracker.lookup_removed(&newest_rec).is_none());
}
