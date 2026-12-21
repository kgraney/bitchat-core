use bitchat_crypto::{
    sign_packet, verify_announcement_binding, verify_packet_signature, x25519_dh, CryptoError,
    Ed25519Keypair, NoiseCipherState, NoiseRole, NoiseSession, NoiseSessionState, X25519Keypair,
    MAX_MESSAGE_SIZE, SESSION_TIMEOUT_MS,
};
use bitchat_wire::{
    decode, encode, short_peer_id_bytes, split_frame_into_fragments, AnnouncementPacket,
    AuthenticatedPeerStatePacket, BitchatPacket, FilePacket, FragmentPayload, FragmentReassembler,
    MessageType, NoisePayload, NoisePayloadType, PeerCapabilities, PrivateMessagePacket,
    ReassemblyStatus,
};

#[test]
fn replay_window_handles_reordering_duplicates_eviction_and_forged_high_nonces() {
    let mut sender = NoiseCipherState::with_key([0x42; 32], true);
    let mut receiver = NoiseCipherState::with_key([0x42; 32], true);

    // Pre-encrypt nonces 0..=1050
    let ciphertexts: Vec<Vec<u8>> = (0u32..=1050)
        .map(|i| {
            sender
                .encrypt_with_ad(&[], format!("msg-{i}").as_bytes())
                .unwrap()
        })
        .collect();

    // 1. Out-of-order delivery: 5, 0, 2, 1, 4, 3 all succeed!
    for idx in [5usize, 0, 2, 1, 4, 3] {
        let pt = receiver.decrypt_with_ad(&[], &ciphertexts[idx]).unwrap();
        assert_eq!(pt, format!("msg-{idx}").as_bytes());
    }

    // 2. Replaying any seen nonce (0, 3, 5) is rejected with ReplayDetected.
    for dup in [0usize, 3, 5] {
        assert_eq!(
            receiver.decrypt_with_ad(&[], &ciphertexts[dup]),
            Err(CryptoError::ReplayDetected)
        );
    }

    // 3. Forged packet with huge nonce (9999) MUST fail decryption AND NOT advance replay window!
    let mut forged = ciphertexts[10].clone();
    forged[0..4].copy_from_slice(&9999u32.to_be_bytes());
    assert_eq!(
        receiver.decrypt_with_ad(&[], &forged),
        Err(CryptoError::DecryptionFailed)
    );
    // Legitimate nonce 6 still decrypts cleanly (window was NOT poisoned by forged nonce 9999!)
    assert_eq!(
        receiver.decrypt_with_ad(&[], &ciphertexts[6]).unwrap(),
        b"msg-6"
    );

    // 4. Advance window to nonce 1030:
    //    - nonce 6 (<= 1030 - 1024 = 6) is outside window -> ReplayDetected
    //    - nonce 7 (> 6) is inside window and unseen -> accepted!
    assert_eq!(
        receiver.decrypt_with_ad(&[], &ciphertexts[1030]).unwrap(),
        b"msg-1030"
    );
    assert_eq!(
        receiver.decrypt_with_ad(&[], &ciphertexts[6]),
        Err(CryptoError::ReplayDetected)
    );
    assert_eq!(
        receiver.decrypt_with_ad(&[], &ciphertexts[7]).unwrap(),
        b"msg-7"
    );
    // Replaying nonce 7 fails
    assert_eq!(
        receiver.decrypt_with_ad(&[], &ciphertexts[7]),
        Err(CryptoError::ReplayDetected)
    );
}

#[test]
fn peer_id_binding_rejects_impersonation_and_low_order_keys() {
    let alice_static = X25519Keypair::generate().unwrap();
    let bob_static = X25519Keypair::generate().unwrap();
    let mallory_static = X25519Keypair::generate().unwrap();

    let alice_id = short_peer_id_bytes(alice_static.public_key_bytes());
    let bob_id = short_peer_id_bytes(bob_static.public_key_bytes());

    // Alice expects Bob's peer ID, but Mallory answers with Mallory's static key!
    let mut alice_sess = NoiseSession::new_xx(
        NoiseRole::Initiator,
        alice_static.clone(),
        Some(bob_id),
        1_000,
    );
    let mut mallory_sess =
        NoiseSession::new_xx(NoiseRole::Responder, mallory_static, Some(alice_id), 1_000);

    let msg1 = alice_sess.start_handshake(1_000).unwrap();
    assert_eq!(msg1.len(), 32);
    let msg2 = mallory_sess
        .process_handshake_message(&msg1, 1_001)
        .unwrap()
        .unwrap();
    assert_eq!(msg2.len(), 96);

    // Alice writes msg3 and immediately validates Bob's static key against bob_id -> MUST FAIL!
    let err = alice_sess
        .process_handshake_message(&msg2, 1_002)
        .unwrap_err();
    assert_eq!(err, CryptoError::PeerIdentityMismatch);
    assert!(!alice_sess.is_established());
    assert_eq!(alice_sess.state(), NoiseSessionState::Handshaking);
    assert_eq!(
        alice_sess.encrypt(b"secret", 1_003),
        Err(CryptoError::NotEstablished)
    );

    // Low-order all-zero public key is rejected cleanly
    assert_eq!(
        x25519_dh(alice_static.private_key_bytes(), &[0u8; 32]),
        Err(CryptoError::WeakPublicKey)
    );
}

#[test]
fn session_limits_private_file_extension_and_timeout_renegotiation() {
    let alice_static = X25519Keypair::generate().unwrap();
    let bob_static = X25519Keypair::generate().unwrap();
    let alice_id = short_peer_id_bytes(alice_static.public_key_bytes());
    let bob_id = short_peer_id_bytes(bob_static.public_key_bytes());

    let t0 = 1_764_460_800_000u64;
    let mut alice = NoiseSession::new_xx(NoiseRole::Initiator, alice_static, Some(bob_id), t0);
    let mut bob = NoiseSession::new_xx(NoiseRole::Responder, bob_static, Some(alice_id), t0);

    let m1 = alice.start_handshake(t0).unwrap();
    let m2 = bob
        .process_handshake_message(&m1, t0 + 10)
        .unwrap()
        .unwrap();
    let m3 = alice
        .process_handshake_message(&m2, t0 + 20)
        .unwrap()
        .unwrap();
    // Noise XX msg 3 = encrypted static (32 + 16 tag) + encrypted empty payload (0 + 16 tag) = 64 bytes
    assert_eq!(m3.len(), 64);
    assert!(bob
        .process_handshake_message(&m3, t0 + 30)
        .unwrap()
        .is_none());

    assert!(alice.is_established());
    assert!(bob.is_established());
    assert_eq!(alice.handshake_hash(), bob.handshake_hash());
    assert_eq!(alice.remote_peer_id(), Some(bob_id));
    assert_eq!(bob.remote_peer_id(), Some(alice_id));

    // 1. Standard non-file message > 65,535 bytes is rejected!
    let mut big_text = vec![NoisePayloadType::PrivateMessage.as_u8()];
    big_text.resize(MAX_MESSAGE_SIZE + 1, b'a');
    assert_eq!(
        alice.encrypt(&big_text, t0 + 100),
        Err(CryptoError::MessageTooLarge)
    );

    // 2. Typed PrivateFile (0x20) payload of 120 KiB succeeds!
    let mut big_file = vec![NoisePayloadType::PrivateFile.as_u8()];
    big_file.resize(120 * 1024, 0x5a);
    let ct_file = alice.encrypt(&big_file, t0 + 200).unwrap();
    let pt_file = bob.decrypt(&ct_file, t0 + 210).unwrap();
    assert_eq!(pt_file, big_file);

    // 3. Proactive renegotiation triggers past 90% of 24h timeout; hard expiry triggers past 24h
    assert!(!alice.needs_renegotiation(t0 + SESSION_TIMEOUT_MS / 2));
    assert!(alice.needs_renegotiation(t0 + (SESSION_TIMEOUT_MS * 91) / 100));
    let ct_fresh = alice.encrypt(b"fresh before expiry", t0 + 300).unwrap();
    assert_eq!(
        alice.encrypt(b"too late", t0 + SESSION_TIMEOUT_MS + 1),
        Err(CryptoError::SessionExpired)
    );
    assert_eq!(
        bob.decrypt(&ct_fresh, t0 + 10 + SESSION_TIMEOUT_MS + 1),
        Err(CryptoError::SessionExpired)
    );
}

#[test]
fn announcement_binding_and_full_mesh_e2e_noise_xx_dm_and_fragmented_file() {
    let alice_noise = X25519Keypair::generate().unwrap();
    let alice_sign = Ed25519Keypair::generate().unwrap();
    let bob_noise = X25519Keypair::generate().unwrap();
    let bob_sign = Ed25519Keypair::generate().unwrap();

    let alice_id = short_peer_id_bytes(alice_noise.public_key_bytes());
    let bob_id = short_peer_id_bytes(bob_noise.public_key_bytes());
    let t0 = 1_764_460_800_000u64;

    // 1. Alice broadcasts signed AnnouncementPacket; Bob validates peer-ID binding + Ed25519 sig
    let ann = AnnouncementPacket {
        nickname: "alice".into(),
        noise_public_key: alice_noise.public_key_bytes().to_vec(),
        signing_public_key: alice_sign.public_key_bytes().to_vec(),
        direct_neighbors: None,
        capabilities: Some(PeerCapabilities::PRIVATE_MEDIA),
        bridge_geohash: None,
        unknown_tlvs: Vec::new(),
    };
    let ann_pkt = sign_packet(
        BitchatPacket {
            version: 1,
            packet_type: MessageType::Announce.as_u8(),
            sender_id: alice_id.to_vec(),
            recipient_id: None,
            timestamp: t0,
            payload: ann.encode().unwrap(),
            signature: None,
            ttl: 7,
            route: None,
            is_rsr: false,
            wire_payload: None,
        },
        alice_sign.seed_bytes(),
    )
    .unwrap();
    let ann_wire = encode(&ann_pkt, true).unwrap();
    let mut rx_ann_pkt = decode(&ann_wire).unwrap();
    // Simulate relay decrementing TTL & toggling is_rsr
    rx_ann_pkt.ttl -= 1;
    rx_ann_pkt.is_rsr = true;
    let rx_ann = AnnouncementPacket::decode(&rx_ann_pkt.payload).unwrap();
    assert!(verify_announcement_binding(&rx_ann_pkt, &rx_ann));
    assert!(verify_packet_signature(
        &rx_ann_pkt,
        alice_sign.public_key_bytes()
    ));

    // Spoofed sender_id breaks announcement binding even with valid Ed25519 signature
    let mut spoofed_pkt = rx_ann_pkt.clone();
    spoofed_pkt.sender_id = bob_id.to_vec();
    assert!(!verify_announcement_binding(&spoofed_pkt, &rx_ann));

    // 2. Noise XX handshake over real BitchatPacket(NoiseHandshake) frames with strict peer-ID binding
    let mut alice_sess = NoiseSession::new_xx(NoiseRole::Initiator, alice_noise, Some(bob_id), t0);
    let mut bob_sess = NoiseSession::new_xx(NoiseRole::Responder, bob_noise, Some(alice_id), t0);

    let hs1 = alice_sess.start_handshake(t0).unwrap();
    let hs1_wire = encode(
        &BitchatPacket {
            version: 1,
            packet_type: MessageType::NoiseHandshake.as_u8(),
            sender_id: alice_id.to_vec(),
            recipient_id: Some(bob_id.to_vec()),
            timestamp: t0 + 1,
            payload: hs1,
            signature: None,
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        },
        true,
    )
    .unwrap();

    let rx_hs1 = decode(&hs1_wire).unwrap();
    let hs2 = bob_sess
        .process_handshake_message(&rx_hs1.payload, t0 + 2)
        .unwrap()
        .unwrap();
    let hs2_wire = encode(
        &BitchatPacket {
            version: 1,
            packet_type: MessageType::NoiseHandshake.as_u8(),
            sender_id: bob_id.to_vec(),
            recipient_id: Some(alice_id.to_vec()),
            timestamp: t0 + 3,
            payload: hs2,
            signature: None,
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        },
        true,
    )
    .unwrap();

    let rx_hs2 = decode(&hs2_wire).unwrap();
    let hs3 = alice_sess
        .process_handshake_message(&rx_hs2.payload, t0 + 4)
        .unwrap()
        .unwrap();
    let hs3_wire = encode(
        &BitchatPacket {
            version: 1,
            packet_type: MessageType::NoiseHandshake.as_u8(),
            sender_id: alice_id.to_vec(),
            recipient_id: Some(bob_id.to_vec()),
            timestamp: t0 + 5,
            payload: hs3,
            signature: None,
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        },
        true,
    )
    .unwrap();

    let rx_hs3 = decode(&hs3_wire).unwrap();
    assert!(bob_sess
        .process_handshake_message(&rx_hs3.payload, t0 + 6)
        .unwrap()
        .is_none());
    assert_eq!(alice_sess.handshake_hash(), bob_sess.handshake_hash());

    // 3. Exchange AuthenticatedPeerStatePacket inside Noise channel
    let aps = AuthenticatedPeerStatePacket {
        capabilities: PeerCapabilities::PRIVATE_MEDIA
            .union(PeerCapabilities::PRIVATE_MEDIA_RECEIPTS),
        signing_public_key: bob_sign.public_key_bytes().to_vec(),
    };
    let aps_noise = NoisePayload {
        payload_type: NoisePayloadType::AuthenticatedPeerState,
        data: aps.encode().unwrap(),
    }
    .encode();
    let aps_ct = bob_sess.encrypt(&aps_noise, t0 + 10).unwrap();
    let aps_pt = alice_sess.decrypt(&aps_ct, t0 + 11).unwrap();
    let rx_aps_env = NoisePayload::decode(&aps_pt).unwrap();
    assert_eq!(
        AuthenticatedPeerStatePacket::decode(&rx_aps_env.data).unwrap(),
        aps
    );

    // 4. Send PrivateMessage + Delivered receipt
    let pm = PrivateMessagePacket {
        message_id: "dm-noise-1".into(),
        content: "encrypted over Noise XX!".into(),
    };
    let pm_ct = alice_sess
        .encrypt(
            &NoisePayload {
                payload_type: NoisePayloadType::PrivateMessage,
                data: pm.encode(false).unwrap(),
            }
            .encode(),
            t0 + 20,
        )
        .unwrap();
    let pm_pt = bob_sess.decrypt(&pm_ct, t0 + 21).unwrap();
    let rx_pm = PrivateMessagePacket::decode(&NoisePayload::decode(&pm_pt).unwrap().data).unwrap();
    assert_eq!(rx_pm, pm);

    // 5. Send a 100 KiB Noise-encrypted FilePacket fragmented over BLE MTU (469 B), scrambled + duplicated
    let image_data: Vec<u8> = (0..(100 * 1024))
        .map(|i| ((i * 29) ^ (i >> 3)) as u8)
        .collect();
    let file_pkt = FilePacket {
        file_name: Some("img_noise_e2e.jpg".into()),
        file_size: Some(image_data.len() as u64),
        mime_type: Some("image/jpeg".into()),
        content: image_data,
    };
    let enc_file_ct = alice_sess
        .encrypt(
            &NoisePayload {
                payload_type: NoisePayloadType::PrivateFile,
                data: file_pkt.encode().unwrap(),
            }
            .encode(),
            t0 + 30,
        )
        .unwrap();

    let outer_file_frame = encode(
        &BitchatPacket {
            version: 2,
            packet_type: MessageType::NoiseEncrypted.as_u8(),
            sender_id: alice_id.to_vec(),
            recipient_id: Some(bob_id.to_vec()),
            timestamp: t0 + 30,
            payload: enc_file_ct,
            signature: None,
            ttl: 5,
            route: None,
            is_rsr: false,
            wire_payload: None,
        },
        false,
    )
    .unwrap();

    let mut fragments = split_frame_into_fragments(
        &outer_file_frame,
        MessageType::NoiseEncrypted.as_u8(),
        [0xfe; 8],
        469,
    )
    .unwrap();
    assert!(fragments.len() > 200);
    fragments.reverse();
    fragments.insert(5, fragments[0].clone()); // duplicate

    let mut reassembler = FragmentReassembler::canonical();
    let mut completed_frame = None;
    for (idx, f) in fragments.into_iter().enumerate() {
        let encoded_f = f.encode().unwrap();
        let decoded_f = FragmentPayload::decode(&encoded_f).unwrap();
        if let ReassemblyStatus::Completed { frame_bytes, .. } = reassembler
            .insert(decoded_f, t0 + 100 + idx as u64)
            .unwrap()
        {
            completed_frame = Some(frame_bytes);
        }
    }

    let rx_outer = decode(&completed_frame.expect("100 KiB file reassembled")).unwrap();
    let rx_pt = bob_sess.decrypt(&rx_outer.payload, t0 + 500).unwrap();
    let rx_noise = NoisePayload::decode(&rx_pt).unwrap();
    assert_eq!(rx_noise.payload_type, NoisePayloadType::PrivateFile);
    let rx_file = FilePacket::decode(&rx_noise.data).unwrap();
    assert_eq!(rx_file, file_pkt);
}
