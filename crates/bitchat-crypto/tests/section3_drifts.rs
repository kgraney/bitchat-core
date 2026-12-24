use bitchat_crypto::{
    ed25519_sign, normalize_noise_slot_key, open_group_message, seal_group_message,
    sign_group_state, verify_group_state, Ed25519Keypair, NoiseSessionManager,
    NoiseSessionRestoreReason, X25519Keypair, HANDSHAKE_RESPONDER_TIMEOUT_MS,
    INITIATOR_COMPLETION_GRACE_MS, QUARANTINE_ROLLBACK_COOLDOWN_MS,
};
use bitchat_wire::{
    encode_group_tlv, group_state_legacy_signing_content, parse_group_tlv, BitchatGroup,
    GroupMember, GroupMessageEnvelope, GroupStatePayload,
};

#[test]
fn group_state_verify_legacy_0x07_only_and_reject_tampered_0x06() {
    let founder = Ed25519Keypair::generate().unwrap();
    let founder_fp = "aa".repeat(32);
    let member_fp = "bb".repeat(32);
    let group_key = [0x42; 32];
    let group = BitchatGroup {
        group_id: [0x10; 16],
        name: "RollingUpgrade".to_string(),
        epoch: 1,
        members: vec![
            GroupMember {
                fingerprint: founder_fp.clone(),
                signing_key: *founder.public_key_bytes(),
                nickname: "founder".to_string(),
                nostr_pubkey_hex: None,
            },
            GroupMember {
                fingerprint: member_fp.clone(),
                signing_key: [0x33; 32],
                nickname: "bob".to_string(),
                nostr_pubkey_hex: None,
            },
        ],
        creator_fingerprint: founder_fp.clone(),
        admin_fingerprints: vec![founder_fp.clone()],
        crew_mode_enabled: false,
    };

    let legacy_data = group_state_legacy_signing_content(&group, &group_key, &founder_fp).unwrap();
    let legacy_sig = ed25519_sign(founder.seed_bytes(), &legacy_data).unwrap();
    let legacy_state = GroupStatePayload {
        group: group.clone(),
        key: group_key,
        signer_fingerprint: founder_fp.clone(),
        ios_legacy_signature: Some(legacy_sig),
        signature: [0u8; 64],
    };

    // 0x07-only verifies when no co-admins / routing / crewMode are present.
    assert!(verify_group_state(&legacy_state, None));

    // If a co-admin is added without 0x0C, verification MUST fail!
    let mut with_admin = legacy_state.clone();
    with_admin.group.admin_fingerprints.push(member_fp);
    assert!(!verify_group_state(&with_admin, None));

    // Full v3-signed state passes, and tampering its 0x07 legacy signature causes failure.
    let v3_state =
        sign_group_state(group, group_key, founder_fp, founder.seed_bytes()).expect("sign");
    assert!(verify_group_state(&v3_state, None));
    let mut bad_legacy = v3_state.clone();
    bad_legacy.ios_legacy_signature.as_mut().unwrap()[0] ^= 0xFF;
    assert!(!verify_group_state(&bad_legacy, None));

    // Group message: tampering inner TLV 0x06 (legacy sig) while keeping valid 0x0D must fail!
    let encoded_env = seal_group_message(
        "hello",
        "m1",
        "alice",
        founder.seed_bytes(),
        None,
        12_000,
        &[0x10; 16],
        1,
        &group_key,
        None,
        None,
    )
    .unwrap();
    let env = GroupMessageEnvelope::decode(&encoded_env).unwrap();
    assert!(open_group_message(&env, &group_key).is_ok());

    // Re-encrypt inner payload with a flipped byte in TLV 0x06 while leaving 0x0D valid.
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    let cipher = ChaCha20Poly1305::new((&group_key).into());
    let mut aad = Vec::with_capacity(20);
    aad.extend_from_slice(&env.group_id);
    aad.extend_from_slice(&env.epoch.to_be_bytes());
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&env.nonce),
            Payload {
                msg: &env.ciphertext,
                aad: &aad,
            },
        )
        .unwrap();
    let mut fields = parse_group_tlv(&pt).unwrap();
    for f in &mut fields {
        if f.field_type == 0x06 {
            f.value[0] ^= 0x01;
        }
    }
    let refs: Vec<(u8, &[u8])> = fields
        .iter()
        .map(|f| (f.field_type, f.value.as_slice()))
        .collect();
    let tampered_pt = encode_group_tlv(&refs).unwrap();
    let mut tampered = env.clone();
    tampered.ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&env.nonce),
            Payload {
                msg: &tampered_pt,
                aad: &aad,
            },
        )
        .unwrap();
    assert!(open_group_message(&tampered, &group_key).is_err());
}

#[test]
fn noise_slot_normalization_quarantine_rollback_cooldown_and_grace() {
    let kp1 = X25519Keypair::generate().unwrap();
    let kp2 = X25519Keypair::generate().unwrap();
    let (alice_kp, bob_kp) = if normalize_noise_slot_key(&hex::encode(kp1.public_key_bytes()))
        < normalize_noise_slot_key(&hex::encode(kp2.public_key_bytes()))
    {
        (kp1, kp2)
    } else {
        (kp2, kp1)
    };

    let alice_full = hex::encode(alice_kp.public_key_bytes());
    let bob_full = hex::encode(bob_kp.public_key_bytes());
    let bob_short = normalize_noise_slot_key(&bob_full);
    assert_eq!(bob_short.len(), 16);
    assert_eq!(
        normalize_noise_slot_key(&format!("noise:{}", bob_full.to_uppercase())),
        bob_short
    );

    let mut alice = NoiseSessionManager::new_ios_quarantine(alice_kp, alice_full.clone());
    let mut bob = NoiseSessionManager::new_ios_quarantine(bob_kp, bob_full.clone());

    // Complete initial handshake using full 64-hex on Alice and short 16-hex on Bob.
    let m1 = alice
        .initiate_handshake(&bob_full, false, false, 1_000)
        .unwrap()
        .unwrap();
    let r2 = bob
        .process_handshake_message(&normalize_noise_slot_key(&alice_full), &m1, 1_010)
        .unwrap();
    let r3 = alice
        .process_handshake_message(&format!("noise:{bob_short}"), &r2.response.unwrap(), 1_020)
        .unwrap();
    assert!(r3.established_now);
    let r_done = bob
        .process_handshake_message(
            &normalize_noise_slot_key(&alice_full),
            &r3.response.unwrap(),
            1_030,
        )
        .unwrap();
    assert!(r_done.established_now);

    // Same slot is accessible via short ID, 64-hex, or `noise:` prefix.
    assert!(alice.has_established_session(&bob_short));
    assert!(alice.has_established_session(&bob_full));

    // Within 1s initiator-completion grace window, a stale/crossed msg1 is suppressed!
    let mut attacker_alice = NoiseSessionManager::new(
        X25519Keypair::generate().unwrap(),
        "1111111111111111".into(),
    );
    let crossed_m1 = attacker_alice
        .initiate_handshake(&bob_short, false, false, 1_500)
        .unwrap()
        .unwrap();
    let grace_res = alice
        .process_handshake_message(
            &bob_short,
            &crossed_m1,
            1_020 + INITIATOR_COMPLETION_GRACE_MS - 1,
        )
        .unwrap();
    assert!(grace_res.response.is_none());
    assert!(alice.has_established_session(&bob_short));

    // After grace window, incoming msg1 puts Alice's established session into quarantine!
    let quarantine_t = 1_020 + INITIATOR_COMPLETION_GRACE_MS + 500;
    let q_res = alice
        .process_handshake_message(&bob_short, &crossed_m1, quarantine_t)
        .unwrap();
    assert!(q_res.response.is_some());
    assert!(alice.is_awaiting_responder_handshake_completion(&bob_short));

    // Bob can STILL send ciphertext on the old session and Alice decrypts it receive-only!
    let ct_from_bob = bob
        .encrypt(&alice_full, b"still alive", quarantine_t + 100)
        .unwrap();
    let dec = alice
        .decrypt_with_session(&bob_short, &ct_from_bob, quarantine_t + 150)
        .unwrap();
    assert_eq!(dec.plaintext, b"still alive");
    assert!(dec.used_previous_session);

    // After 20s responder timeout, quarantine rolls back to the healthy previous session and
    // sets a 60s anti-DoS cooldown against further inbound msg1 quarantine attempts!
    let timeout_t = quarantine_t + HANDSHAKE_RESPONDER_TIMEOUT_MS + 1;
    let report = alice.expire_stale_handshakes(timeout_t);
    assert_eq!(report.restored_sessions.len(), 1);
    assert_eq!(report.restored_sessions[0].peer_id, bob_short);
    assert_eq!(
        report.restored_sessions[0].reason,
        NoiseSessionRestoreReason::PendingConvergence
    );
    assert_eq!(report.recovery_requests.len(), 1);
    assert!(alice.has_established_session(&bob_short));

    // During 60s cooldown, another spoofed msg1 is rejected without touching the live session.
    let cooldown_res = alice
        .process_handshake_message(
            &bob_short,
            &crossed_m1,
            timeout_t + QUARANTINE_ROLLBACK_COOLDOWN_MS - 1,
        )
        .unwrap();
    assert!(cooldown_res.response.is_none());
    assert!(!alice.is_awaiting_responder_handshake_completion(&bob_short));
}
