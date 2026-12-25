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
