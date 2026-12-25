use bitchat_crypto::{
    is_qr_timestamp_fresh, NoiseCipherState, NoiseRole, NoiseSession, NoiseSessionState,
    X25519Keypair, SESSION_TIMEOUT_MS,
};
use bitchat_wire::short_peer_id_bytes;
use proptest::prelude::*;

#[derive(Debug, Clone)]
enum SessionOp {
    SendAliceToBob(Vec<u8>),
    SendBobToAlice(Vec<u8>),
    ReplayLastToBob,
    AdvanceMs(u64),
}

fn arb_session_op() -> impl Strategy<Value = SessionOp> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..128).prop_map(SessionOp::SendAliceToBob),
        prop::collection::vec(any::<u8>(), 0..128).prop_map(SessionOp::SendBobToAlice),
        Just(SessionOp::ReplayLastToBob),
        (1u64..30_000_000u64).prop_map(SessionOp::AdvanceMs),
    ]
}

proptest! {
    #[test]
    fn prop_qr_freshness_matches_exact_i128_spec(
        qr in any::<i64>(),
        now in any::<i64>(),
        skew in any::<i64>(),
    ) {
        let expected = if skew < 0 {
            false
        } else {
            (qr as i128 - now as i128).unsigned_abs() <= skew as u128
        };
        prop_assert_eq!(is_qr_timestamp_fresh(qr, now, skew), expected);
    }

    #[test]
    fn prop_cipher_state_aead_roundtrip_and_tamper_resistance(
        key in prop::array::uniform32(any::<u8>()),
        ad in prop::collection::vec(any::<u8>(), 0..32),
        plaintext in prop::collection::vec(any::<u8>(), 0..256),
        flip_idx in any::<usize>(),
    ) {
        let mut enc = NoiseCipherState::with_key(key, true);
        let mut dec = NoiseCipherState::with_key(key, true);

        let ct = enc.encrypt_with_ad(&ad, &plaintext).unwrap();
        let mut tampered = ct.clone();
        let pos = flip_idx % tampered.len();
        tampered[pos] ^= 0x01;

        // Tampered ciphertext MUST fail authentication AND must NOT consume the nonce slot!
        prop_assert!(dec.decrypt_with_ad(&ad, &tampered).is_err());

        // Legitimate ciphertext must still decrypt cleanly afterwards
        let pt = dec.decrypt_with_ad(&ad, &ct).unwrap();
        prop_assert_eq!(pt, plaintext);

        // Immediate replay of authentic ciphertext MUST fail
        prop_assert!(dec.decrypt_with_ad(&ad, &ct).is_err());
    }

    /// Refinement test for `NoiseSessionLifecycle.tla`:
    /// Verifies peer-ID binding, replay resistance, and 24h timeout enforcement on real `NoiseSession`.
    #[test]
    fn prop_noise_session_refines_tla_lifecycle_invariants(
        ops in prop::collection::vec(arb_session_op(), 1..40),
    ) {
        let alice_kp = X25519Keypair::generate().unwrap();
        let bob_kp = X25519Keypair::generate().unwrap();
        let mallory_kp = X25519Keypair::generate().unwrap();
        let alice_id = short_peer_id_bytes(alice_kp.public_key_bytes());
        let bob_id = short_peer_id_bytes(bob_kp.public_key_bytes());
        let t0 = 1_764_460_800_000u64;

        // 1. Impersonation MUST never expose transport ciphers (InvNoTransportWithoutBoundIdentity)
        //    and MUST leave the handshake open for the genuine peer (CompleteHandshake, mismatch branch).
        let mut victim = NoiseSession::new_xx(NoiseRole::Initiator, alice_kp.clone(), Some(bob_id), t0);
        let mut mallory = NoiseSession::new_xx(NoiseRole::Responder, mallory_kp, Some(alice_id), t0);
        let vm1 = victim.start_handshake(t0).unwrap();
        let vm2 = mallory.process_handshake_message(&vm1, t0 + 1).unwrap().unwrap();
        prop_assert!(victim.process_handshake_message(&vm2, t0 + 2).is_err());
        prop_assert_eq!(victim.state(), NoiseSessionState::Handshaking);
        prop_assert!(victim.encrypt(b"test", t0 + 3).is_err());

        // 2. Legitimate Noise XX establishment + transactional rollback on corrupt msg2
        let mut alice = NoiseSession::new_xx(NoiseRole::Initiator, alice_kp, Some(bob_id), t0);
        let mut bob = NoiseSession::new_xx(NoiseRole::Responder, bob_kp, Some(alice_id), t0);
        let m1 = alice.start_handshake(t0).unwrap();
        let m2 = bob.process_handshake_message(&m1, t0 + 1).unwrap().unwrap();
        let mut bad_m2 = m2.clone();
        bad_m2[40] ^= 0x55;
        prop_assert!(alice.process_handshake_message(&bad_m2, t0 + 2).is_err());
        prop_assert_eq!(alice.state(), NoiseSessionState::Handshaking);
        // Legitimate m2 MUST still succeed because failed read_message rolled back cleanly!
        let m3 = alice.process_handshake_message(&m2, t0 + 2).unwrap().unwrap();
        prop_assert!(bob.process_handshake_message(&m3, t0 + 3).unwrap().is_none());
        prop_assert_eq!(alice.handshake_hash(), bob.handshake_hash());

        let mut now = t0 + 10;
        let mut last_ct_to_bob: Option<Vec<u8>> = None;

        for op in ops {
            match op {
                SessionOp::AdvanceMs(dt) => {
                    now = now.saturating_add(dt);
                }
                SessionOp::SendAliceToBob(msg) => {
                    // Alice's session_start_ms is t0 (set in start_handshake)
                    let expired_a = now.saturating_sub(t0) > SESSION_TIMEOUT_MS;
                    let res = alice.encrypt(&msg, now);
                    if expired_a {
                        prop_assert!(res.is_err(), "InvExpiredSessionCannotEncrypt violated");
                    } else {
                        let ct = res.unwrap();
                        // Bob's session_start_ms is t0 + 1 (set on responder lazy-init)
                        let expired_b = now.saturating_sub(t0 + 1) > SESSION_TIMEOUT_MS;
                        let dec = bob.decrypt(&ct, now);
                        if expired_b {
                            prop_assert!(dec.is_err(), "InvExpiredSessionCannotDecrypt violated");
                        } else {
                            prop_assert_eq!(dec.unwrap(), msg);
                            last_ct_to_bob = Some(ct);
                        }
                    }
                }
                SessionOp::SendBobToAlice(msg) => {
                    let expired_b = now.saturating_sub(t0 + 1) > SESSION_TIMEOUT_MS;
                    let res = bob.encrypt(&msg, now);
                    if expired_b {
                        prop_assert!(res.is_err());
                    } else {
                        let ct = res.unwrap();
                        let expired_a = now.saturating_sub(t0) > SESSION_TIMEOUT_MS;
                        let dec = alice.decrypt(&ct, now);
                        if expired_a {
                            prop_assert!(dec.is_err());
                        } else {
                            prop_assert_eq!(dec.unwrap(), msg);
                        }
                    }
                }
                SessionOp::ReplayLastToBob => {
                    if let Some(ref ct) = last_ct_to_bob {
                        // InvNoReplayAccepted: replay MUST ALWAYS be rejected
                        prop_assert!(bob.decrypt(ct, now).is_err());
                    }
                }
            }
        }

        // 3. ResetSession transitions cleanly back to Uninitialized and clears all session state
        alice.reset(now);
        prop_assert_eq!(alice.state(), NoiseSessionState::Uninitialized);
        prop_assert!(!alice.is_established());
        prop_assert!(alice.remote_static_public_key().is_none());
        prop_assert!(alice.handshake_hash().is_none());
        prop_assert!(alice.encrypt(b"after-reset", now).is_err());
    }
}
