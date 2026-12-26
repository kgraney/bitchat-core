//! A handshake that loses a message, or is disturbed by forged ones, must not leave two peers
//! holding different keys or stop us from starting a session.

use bitchat_crypto::*;

struct Peer {
    id: String,
    mgr: NoiseSessionManager,
}

fn peer(ios: bool) -> Peer {
    let kp = X25519Keypair::generate().unwrap();
    let id = bitchat_wire::short_peer_id_hex(kp.public_key_bytes());
    let mut mgr = NoiseSessionManager::new(kp, id.clone());
    mgr.set_ios_quarantine_mode(ios);
    Peer { id, mgr }
}

fn finish(a: &mut Peer, b: &mut Peer, m1: &[u8], t: u64) {
    let m2 = b.mgr.process_handshake_message(&a.id, m1, t).unwrap();
    let m3 = a
        .mgr
        .process_handshake_message(&b.id, &m2.response.unwrap(), t)
        .unwrap();
    let done = b
        .mgr
        .process_handshake_message(&a.id, &m3.response.unwrap(), t)
        .unwrap();
    assert!(done.established_now);
}

fn pair(ios: bool, t: u64) -> (Peer, Peer) {
    let (mut a, mut b) = (peer(ios), peer(ios));
    let m1 = a.mgr.initiate_handshake(&b.id, false, false, t).unwrap();
    finish(&mut a, &mut b, &m1.unwrap(), t);
    (a, b)
}

fn forged_msg1() -> Vec<u8> {
    X25519Keypair::generate()
        .unwrap()
        .public_key_bytes()
        .to_vec()
}

fn can_talk(a: &mut Peer, b: &mut Peer, t: u64) -> bool {
    let to_b = a.mgr.encrypt(&b.id, b"hi", t).unwrap();
    let to_a = b.mgr.encrypt(&a.id, b"hi", t).unwrap();
    b.mgr.decrypt_with_session(&a.id, &to_b, t).is_ok()
        && a.mgr.decrypt_with_session(&b.id, &to_a, t).is_ok()
}

/// A starts a replacement handshake; `forge` puts a stranger's Message 1 in front of Message 3.
/// Returns with A on the new keys and B on the old ones.
fn split(a: &mut Peer, b: &mut Peer, forge: bool, t: u64) {
    let m1 = a.mgr.initiate_reconnect_handshake(&b.id, t).unwrap();
    let m2 = b.mgr.process_handshake_message(&a.id, &m1.unwrap(), t);
    let m2 = m2.unwrap().response.unwrap();
    if forge {
        b.mgr
            .process_handshake_message(&a.id, &forged_msg1(), t)
            .unwrap();
    }
    let m3 = a.mgr.process_handshake_message(&b.id, &m2, t).unwrap();
    assert!(m3.established_now);
    if forge {
        assert!(b
            .mgr
            .process_handshake_message(&a.id, &m3.response.unwrap(), t)
            .is_err());
    }
}

#[test]
fn lost_or_displaced_message3_is_repaired_by_the_responder() {
    for forge in [false, true] {
        let (mut a, mut b) = pair(false, 1_000);
        let t = 100_000;
        split(&mut a, &mut b, forge, t);
        assert!(!can_talk(&mut a, &mut b, t + 31_000));
        assert!(b.mgr.needs_sweep());

        let sweep = t + HANDSHAKE_TIMEOUT_MS + 1;
        let requests = b.mgr.expire_stale_handshakes(sweep).recovery_requests;
        assert_eq!(requests.len(), 1);
        let m1 = b
            .mgr
            .prepare_handshake_recovery(&a.id, requests[0].token, sweep)
            .unwrap();
        // The old session stays in service until the replacement completes.
        assert!(b.mgr.has_established_session(&a.id));
        finish(&mut b, &mut a, &m1, sweep);
        assert!(can_talk(&mut a, &mut b, sweep + 40_000));

        for s in 0..600 {
            let at = sweep + 40_000 + s * 2_000;
            assert!(b
                .mgr
                .expire_stale_handshakes(at)
                .recovery_requests
                .is_empty());
        }
    }
}

#[test]
fn recovery_is_retried_while_the_peer_is_away_and_then_stops() {
    let (mut a, mut b) = pair(false, 1_000);
    let t = 100_000;
    split(&mut a, &mut b, false, t);
    let mut asked_at = Vec::new();
    for s in 1..3_600 {
        let now = t + s * 1_000;
        for req in b.mgr.expire_stale_handshakes(now).recovery_requests {
            b.mgr.cancel_handshake_recovery(&req.peer_id, req.token);
            asked_at.push(s);
        }
    }
    assert_eq!(asked_at.len(), REPLACEMENT_RECOVERY_MAX_ATTEMPTS as usize);
    assert!(
        asked_at.windows(2).all(|w| w[1] - w[0] >= 60),
        "{asked_at:?}"
    );
    assert!(!b.mgr.needs_sweep());
}

#[test]
fn forged_message1s_trigger_at_most_one_recovery_per_minute() {
    let (mut a, mut b) = pair(false, 1_000);
    let mut handshakes = 0;
    for s in 0..600u64 {
        let now = 100_000 + s * 1_000;
        if s % 7 == 0 {
            b.mgr
                .process_handshake_message(&a.id, &forged_msg1(), now)
                .unwrap();
        }
        for req in b.mgr.expire_stale_handshakes(now).recovery_requests {
            let m1 = b
                .mgr
                .prepare_handshake_recovery(&a.id, req.token, now)
                .unwrap();
            finish(&mut b, &mut a, &m1, now);
            handshakes += 1;
        }
        assert!(can_talk(&mut a, &mut b, now));
    }
    assert!((1..=10).contains(&handshakes), "{handshakes}");
}

#[test]
fn recovery_still_happens_after_the_clock_is_set_back() {
    let (mut a, mut b) = pair(false, 1_000);
    let day = 86_400_000;
    split(&mut a, &mut b, false, 100_000 + day);
    let report = b.mgr.expire_stale_handshakes(200_000);
    assert_eq!(report.recovery_requests.len(), 1);
}

#[test]
fn forged_message1s_do_not_hold_the_slot() {
    for ios in [false, true] {
        let mut a = peer(ios);
        let b = peer(ios);
        let started = (0..10u64).any(|i| {
            let t = 1_000 + i * 9_000;
            a.mgr
                .process_handshake_message(&b.id, &forged_msg1(), t)
                .unwrap();
            (1..4).any(|s| {
                a.mgr
                    .initiate_handshake(&b.id, false, true, t + s * 2_000)
                    .unwrap()
                    .is_some()
            })
        });
        assert!(started, "ios={ios}");
    }
}

#[test]
fn an_attempt_blocked_by_a_responder_is_retried_when_it_times_out() {
    let mut a = peer(false);
    let b = peer(false);
    a.mgr
        .process_handshake_message(&b.id, &forged_msg1(), 1_000)
        .unwrap();
    assert_eq!(
        a.mgr.initiate_handshake(&b.id, false, true, 2_000).unwrap(),
        None
    );
    let report = a.mgr.expire_stale_handshakes(12_000);
    let token = report.recovery_requests[0].token;
    assert!(a
        .mgr
        .prepare_handshake_recovery(&b.id, token, 12_000)
        .is_some());
}

#[test]
fn ios_rollback_recovery_starts_a_handshake() {
    let (mut a, mut b) = pair(true, 1_000);
    b.mgr
        .process_handshake_message(&a.id, &forged_msg1(), 100_000)
        .unwrap();
    let now = 121_000;
    let report = b.mgr.expire_stale_handshakes(now);
    assert_eq!(report.restored_sessions.len(), 1);
    let m1 = b
        .mgr
        .prepare_handshake_recovery(&a.id, report.recovery_requests[0].token, now)
        .unwrap();
    finish(&mut b, &mut a, &m1, now);
    assert!(can_talk(&mut a, &mut b, now));
}

#[test]
fn weak_msg1_in_ios_quarantine_does_not_arm_rollback_cooldown() {
    let (mut a, mut b) = pair(true, 1_000);
    let err = a
        .mgr
        .process_handshake_message(&b.id, &[0u8; 32], 10_000)
        .unwrap_err();
    assert_eq!(err, bitchat_crypto::CryptoError::WeakPublicKey);
    assert!(can_talk(&mut a, &mut b, 10_100));

    // Rebooted B can immediately reconnect without being locked out for 60s.
    b.mgr.remove_session(&a.id);
    let m1 = b
        .mgr
        .initiate_handshake(&a.id, false, true, 10_500)
        .unwrap()
        .unwrap();
    let res = a.mgr.process_handshake_message(&b.id, &m1, 10_500).unwrap();
    assert!(res.response.is_some());
}

#[test]
fn ios_rollback_recovery_from_higher_id_does_not_deadlock_on_simultaneous_msg1() {
    let (mut a, mut b) = pair(true, 1_000);
    let (hi, lo) = if a.id > b.id {
        (&mut a, &mut b)
    } else {
        (&mut b, &mut a)
    };
    // Trigger quarantine rollback on higher-ID peer.
    hi.mgr
        .process_handshake_message(&lo.id, &forged_msg1(), 100_000)
        .unwrap();
    let report = hi.mgr.expire_stale_handshakes(121_000);
    assert_eq!(report.recovery_requests.len(), 1);

    // Higher-ID peer starts convergence recovery while rebooted lower-ID peer sends msg1.
    let m1_hi = hi
        .mgr
        .prepare_handshake_recovery(&lo.id, report.recovery_requests[0].token, 121_005)
        .unwrap();
    lo.mgr.remove_session(&hi.id);
    let m1_lo = lo
        .mgr
        .initiate_handshake(&hi.id, false, true, 121_005)
        .unwrap()
        .unwrap();

    // Lower-ID refuses to yield; higher-ID must yield instead of dropping on cooldown.
    let lo_res = lo
        .mgr
        .process_handshake_message(&hi.id, &m1_hi, 121_010)
        .unwrap();
    assert!(lo_res.response.is_none());
    finish(lo, hi, &m1_lo, 121_015);
    assert!(can_talk(hi, lo, 121_020));
}

#[test]
fn initiate_handshake_restores_quarantined_session_on_stale_responder() {
    let (mut a, mut b) = pair(true, 1_000);
    a.mgr
        .process_handshake_message(&b.id, &forged_msg1(), 10_000)
        .unwrap();
    // Past responder deadline (30_000), before expire_stale_handshakes runs.
    let out = a
        .mgr
        .initiate_handshake(&b.id, false, true, 31_000)
        .unwrap();
    assert!(out.is_none());
    assert!(can_talk(&mut a, &mut b, 31_100));
}

#[test]
fn idempotent_initiate_does_not_disarm_rollback_cooldown() {
    let (mut a, b) = pair(true, 1_000);
    a.mgr
        .process_handshake_message(&b.id, &forged_msg1(), 10_000)
        .unwrap();
    let report = a.mgr.expire_stale_handshakes(31_000);
    assert_eq!(report.restored_sessions.len(), 1);
    // Routine no-op ensure call must not strip the 60s rollback cooldown.
    assert!(a
        .mgr
        .initiate_handshake(&b.id, false, true, 31_100)
        .unwrap()
        .is_none());
    let res = a
        .mgr
        .process_handshake_message(&b.id, &forged_msg1(), 31_200)
        .unwrap();
    assert!(res.response.is_none());
}

#[test]
fn displacing_expired_responder_does_not_inherit_past_deadline() {
    let mut a = peer(false);
    let mut b = peer(false);
    a.mgr
        .process_handshake_message(&b.id, &forged_msg1(), 1_000)
        .unwrap();
    // Prior responder passed hard deadline at 21_000 without sweep; real B starts at 25_000.
    let m1 = b
        .mgr
        .initiate_handshake(&a.id, false, true, 25_000)
        .unwrap()
        .unwrap();
    let m2 = a
        .mgr
        .process_handshake_message(&b.id, &m1, 25_000)
        .unwrap()
        .response
        .unwrap();
    // Sweep at 25_001 must NOT kill the brand-new responder.
    let report = a.mgr.expire_stale_handshakes(25_001);
    assert!(report.timed_out_peers.is_empty());
    let m3 = b
        .mgr
        .process_handshake_message(&a.id, &m2, 25_002)
        .unwrap()
        .response
        .unwrap();
    a.mgr.process_handshake_message(&b.id, &m3, 25_003).unwrap();
    assert!(can_talk(&mut a, &mut b, 25_010));
}

#[test]
fn backward_clock_jump_does_not_wedge_ios_grace_or_cooldown() {
    let (mut a, mut b) = pair(true, 100_000_000);
    let (lo, hi) = if a.id < b.id {
        (&mut a, &mut b)
    } else {
        (&mut b, &mut a)
    };
    // Clock steps back by 1 hour; inbound msg1 must not be locked out for an hour.
    hi.mgr.remove_session(&lo.id);
    let m1 = hi
        .mgr
        .initiate_handshake(&lo.id, false, true, 96_400_000)
        .unwrap()
        .unwrap();
    let res = lo
        .mgr
        .process_handshake_message(&hi.id, &m1, 96_400_000)
        .unwrap();
    assert!(res.response.is_some());
}

#[test]
fn l7_early_ciphertext_normalizes_peer_id_and_decrypt_uses_previous_session_while_handshaking() {
    use bitchat_crypto::{normalize_noise_slot_key, EarlyCiphertextBuffer};

    // L-7c: EarlyCiphertextBuffer normalizes uppercase/noise:/64-hex peer IDs into one slot.
    let mut buf = EarlyCiphertextBuffer::new();
    let p = peer(false);
    let upper_short = p.id.to_ascii_uppercase();
    let prefixed = format!("noise:{}", p.id);
    assert!(buf.defer(&upper_short, 1_000, vec![1, 2, 3], 1_000));
    assert!(buf.defer(&prefixed, 1_001, vec![4, 5, 6], 1_001));
    assert_eq!(buf.total_count(), 2);
    let drained = buf.drain_for_peer(&normalize_noise_slot_key(&upper_short), 1_002);
    assert_eq!(drained.len(), 2);
    assert_eq!(buf.total_count(), 0);

    // L-7b: decrypt_with_session checks previous_sessions even while a new handshake is in flight.
    let (mut a, mut b) = pair(true, 1_000);
    // Encrypt a packet on session 1 before rekeying.
    let old_ct = b.mgr.encrypt(&a.id, b"in-flight-s1", 2_000).unwrap();
    // Rekey cleanly from A so A promotes session 2 and moves session 1 into a.previous_sessions
    // (30s receive-only grace window).
    let m1 = a
        .mgr
        .initiate_handshake(&b.id, true, false, 3_000)
        .unwrap()
        .unwrap();
    finish(&mut a, &mut b, &m1, 3_005);
    // Now start a responder handshake on A (past the 1s post-initiator grace so it always
    // enters quarantine, moving session 2 into quarantined_transports and putting an
    // unestablished responder in sessions[slot]) while session 1 is still in previous_sessions.
    a.mgr
        .process_handshake_message(&b.id, &forged_msg1(), 5_000)
        .unwrap();
    assert!(!a.mgr.has_established_session(&b.id));
    let dec = a.mgr.decrypt_with_session(&b.id, &old_ct, 5_100).unwrap();
    assert_eq!(dec.plaintext, b"in-flight-s1");
    assert!(dec.used_previous_session);
}

#[test]
fn l7_64_hex_static_key_pinning_survives_subsequent_16_hex_handshake_frames() {
    let mut a = peer(false);
    let b_kp = X25519Keypair::generate().unwrap();
    let b_pub = *b_kp.public_key_bytes();
    let b_id = bitchat_wire::short_peer_id_hex(&b_pub);
    let mut b_mgr = NoiseSessionManager::new(b_kp, b_id.clone());

    // 1. Legitimate 64-hex static-key pin succeeds even when subsequent frames use 16-hex IDs.
    let b_pin_hex = hex::encode(b_pub);
    let ok_m1 = a
        .mgr
        .initiate_handshake(&b_pin_hex, false, false, 1_000)
        .unwrap()
        .unwrap();
    let ok_m2 = b_mgr
        .process_handshake_message(&a.id, &ok_m1, 1_005)
        .unwrap()
        .response
        .unwrap();
    let ok_m3 = a
        .mgr
        .process_handshake_message(&b_id, &ok_m2, 1_010)
        .unwrap();
    assert!(ok_m3.established_now);
    assert_eq!(ok_m3.authenticated_remote_static_key, Some(b_pub));

    // 2. Mismatched 64-hex static-key pin fails with PeerIdentityMismatch even when the
    // response arrives tagged with the pinned key's 16-hex short ID.
    let mut a2 = peer(false);
    let fake_pin = [0x99u8; 32];
    let fake_pin_hex = hex::encode(fake_pin);
    let fake_short_id = bitchat_wire::short_peer_id_hex(&fake_pin);
    let m1 = a2
        .mgr
        .initiate_handshake(&fake_pin_hex, false, false, 2_000)
        .unwrap()
        .unwrap();
    let mut c = peer(false);
    let m2 = c
        .mgr
        .process_handshake_message(&a2.id, &m1, 2_005)
        .unwrap()
        .response
        .unwrap();
    let err = a2
        .mgr
        .process_handshake_message(&fake_short_id, &m2, 2_010)
        .unwrap_err();
    assert_eq!(err, CryptoError::PeerIdentityMismatch);
}
