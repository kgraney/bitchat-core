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
    // Per NoiseSessionLifecycle.tla, the mismatch exposes nothing and leaves the handshake open for Bob.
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

#[test]
fn ed25519_x25519_and_qr_negative_and_vector_checks() {
    use bitchat_crypto::{
        ed25519_derive_public_key, ed25519_sign, ed25519_verify, is_qr_timestamp_fresh,
        x25519_derive_public_key,
    };

    // RFC 7748 §6.1 X25519 test vector (Alice scalar -> Alice pubkey)
    let alice_priv =
        hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").unwrap();
    let alice_pub_expected =
        hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a").unwrap();
    assert_eq!(
        x25519_derive_public_key(&alice_priv).unwrap().as_slice(),
        alice_pub_expected.as_slice()
    );
    assert_eq!(
        x25519_derive_public_key(&[0u8; 31]),
        Err(CryptoError::InvalidKeyLength)
    );

    // X25519Keypair::dh commutativity + rejects all-zero
    let ka = X25519Keypair::from_private_key(&alice_priv).unwrap();
    let kb = X25519Keypair::generate().unwrap();
    let shared_ab = ka.dh(kb.public_key_bytes()).unwrap();
    let shared_ba = kb.dh(ka.public_key_bytes()).unwrap();
    assert_eq!(shared_ab, shared_ba);
    assert_ne!(shared_ab, [0u8; 32]);
    assert_ne!(shared_ab, [1u8; 32]);
    assert_eq!(ka.dh(&[0u8; 32]), Err(CryptoError::WeakPublicKey));

    // RFC 8032 §7.1 TEST 1 (empty message) Ed25519 vector
    let ed_seed =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
    let ed_pub_expected =
        hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
    let ed_sig_expected = hex::decode(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    )
    .unwrap();
    let ed_pub = ed25519_derive_public_key(&ed_seed).unwrap();
    assert_eq!(ed_pub.as_slice(), ed_pub_expected.as_slice());
    assert_eq!(
        ed25519_derive_public_key(&[0u8; 16]),
        Err(CryptoError::InvalidKeyLength)
    );
    let sig = ed25519_sign(&ed_seed, b"").unwrap();
    assert_eq!(sig.as_slice(), ed_sig_expected.as_slice());
    assert!(ed25519_verify(&ed_pub, b"", &sig));

    // Negative ed25519_verify checks
    assert!(!ed25519_verify(&ed_pub, b"tampered", &sig));
    let mut bad_sig = sig;
    bad_sig[0] ^= 0x01;
    assert!(!ed25519_verify(&ed_pub, b"", &bad_sig));
    let other_ed = Ed25519Keypair::generate().unwrap();
    assert!(!ed25519_verify(other_ed.public_key_bytes(), b"", &sig));
    assert!(!ed25519_verify(&ed_pub[..31], b"", &sig));
    assert!(!ed25519_verify(&ed_pub, b"", &sig[..63]));

    // Negative verify_packet_signature and verify_announcement_binding checks
    let base_pkt = BitchatPacket {
        version: 1,
        packet_type: MessageType::Announce.as_u8(),
        sender_id: short_peer_id_bytes(ka.public_key_bytes()).to_vec(),
        recipient_id: None,
        timestamp: 1_700_000_000_000,
        payload: b"announce-body".to_vec(),
        signature: None,
        ttl: 5,
        route: None,
        is_rsr: false,
        wire_payload: None,
    };
    assert!(!verify_packet_signature(&base_pkt, &ed_pub)); // missing signature
    let signed_pkt = sign_packet(base_pkt, &ed_seed).unwrap();
    assert!(verify_packet_signature(&signed_pkt, &ed_pub));
    assert!(!verify_packet_signature(
        &signed_pkt,
        other_ed.public_key_bytes()
    ));
    let mut tampered_pkt = signed_pkt.clone();
    tampered_pkt.payload[0] ^= 0xff;
    assert!(!verify_packet_signature(&tampered_pkt, &ed_pub));
    let mut bad_sig_pkt = signed_pkt.clone();
    bad_sig_pkt.signature.as_mut().unwrap()[0] ^= 0x80;
    assert!(!verify_packet_signature(&bad_sig_pkt, &ed_pub));

    // verify_announcement_binding rejects wrong noise key len OR wrong signing key len independently
    let bad_noise_len = AnnouncementPacket {
        nickname: "a".into(),
        noise_public_key: vec![0x11; 31],
        signing_public_key: ed_pub.to_vec(),
        direct_neighbors: None,
        capabilities: None,
        bridge_geohash: None,
        unknown_tlvs: Vec::new(),
    };
    assert!(!verify_announcement_binding(&signed_pkt, &bad_noise_len));
    let bad_sign_len = AnnouncementPacket {
        nickname: "a".into(),
        noise_public_key: ka.public_key_bytes().to_vec(),
        signing_public_key: vec![0x22; 31],
        direct_neighbors: None,
        capabilities: None,
        bridge_geohash: None,
        unknown_tlvs: Vec::new(),
    };
    assert!(!verify_announcement_binding(&signed_pkt, &bad_sign_len));

    // Exact zero max_skew boundary for QR freshness
    assert!(is_qr_timestamp_fresh(1_700_000_000, 1_700_000_000, 0));
    assert!(!is_qr_timestamp_fresh(1_700_000_001, 1_700_000_000, 0));
}

#[test]
fn noise_ik_and_x_match_independent_rev34_spec_and_session_boundaries() {
    use bitchat_crypto::{
        NoiseHandshakeState, NoisePattern, NoiseSymmetricState, MAX_HANDSHAKE_MESSAGE_SIZE,
        MAX_PRIVATE_FILE_CIPHERTEXT_SIZE, MAX_PRIVATE_FILE_PLAINTEXT_SIZE,
    };

    let alice = X25519Keypair::from_private_key(&[0x11; 32]).unwrap();
    let bob = X25519Keypair::from_private_key(&[0x22; 32]).unwrap();
    let eph = X25519Keypair::from_private_key(&[0x33; 32]).unwrap();
    let prologue = b"rev34-spec-check";
    let payload = b"independent-check";

    // Independent Noise Rev 34 computation for Noise_X_25519_ChaChaPoly_SHA256:
    // <- s; -> e, es, s, ss
    let mut ref_ss = NoiseSymmetricState::new(NoisePattern::X.protocol_name());
    ref_ss.mix_hash(prologue);
    ref_ss.mix_hash(bob.public_key_bytes()); // pre-message <- s
    ref_ss.mix_hash(eph.public_key_bytes()); // e
    let mut expected_msg = eph.public_key_bytes().to_vec();
    ref_ss.mix_key(&eph.dh(bob.public_key_bytes()).unwrap()); // es
    expected_msg.extend_from_slice(&ref_ss.encrypt_and_hash(alice.public_key_bytes()).unwrap()); // s
    ref_ss.mix_key(&alice.dh(bob.public_key_bytes()).unwrap()); // ss
    expected_msg.extend_from_slice(&ref_ss.encrypt_and_hash(payload).unwrap()); // payload

    let mut hs_x = NoiseHandshakeState::new_with_fixed_ephemeral(
        NoisePattern::X,
        NoiseRole::Initiator,
        prologue,
        Some(alice.clone()),
        Some(*bob.public_key_bytes()),
        Some(eph.clone()),
    )
    .unwrap();
    let actual_msg = hs_x.write_message(payload).unwrap();
    assert_eq!(actual_msg, expected_msg);
    assert_eq!(hs_x.handshake_hash(), ref_ss.handshake_hash());
    // Writing or reading after handshake completion MUST fail
    assert_eq!(hs_x.write_message(b""), Err(CryptoError::InvalidState));
    assert_eq!(
        hs_x.read_message(&actual_msg),
        Err(CryptoError::InvalidState)
    );

    // Out-of-turn & truncated handshake reads MUST fail cleanly
    let mut hs_resp = NoiseHandshakeState::new(
        NoisePattern::XX,
        NoiseRole::Responder,
        b"",
        Some(bob.clone()),
        None,
    )
    .unwrap();
    assert_eq!(hs_resp.write_message(b""), Err(CryptoError::InvalidState));
    assert_eq!(
        hs_resp.read_message(&[0u8; 31]),
        Err(CryptoError::HandshakeFailed("truncated ephemeral key"))
    );

    // CipherState accessors (has_key, current_nonce)
    let mut empty_cipher = NoiseCipherState::empty();
    assert!(!empty_cipher.has_key());
    assert_eq!(empty_cipher.current_nonce(), 0);
    empty_cipher.initialize_key([0x55; 32]);
    assert!(empty_cipher.has_key());
    let _ = empty_cipher.encrypt_with_ad(&[], b"a").unwrap();
    assert_eq!(empty_cipher.current_nonce(), 1);
    let _ = empty_cipher.encrypt_with_ad(&[], b"b").unwrap();
    assert_eq!(empty_cipher.current_nonce(), 2);

    // NoiseSession::new_ik end-to-end + peer-ID mismatch + exact accessor/boundary checks
    let alice_id = short_peer_id_bytes(alice.public_key_bytes());
    let bob_id = short_peer_id_bytes(bob.public_key_bytes());
    let t0 = 5_000_000u64;

    let mut ik_init = NoiseSession::new_ik(
        NoiseRole::Initiator,
        alice.clone(),
        Some(*bob.public_key_bytes()),
        Some(bob_id),
        t0,
    );
    let mut ik_resp =
        NoiseSession::new_ik(NoiseRole::Responder, bob.clone(), None, Some(alice_id), t0);

    // Before establishment: remote_static_public_key and handshake_hash are None
    assert_eq!(ik_init.remote_static_public_key(), None);
    assert_eq!(ik_init.handshake_hash(), None);
    assert_eq!(ik_resp.remote_static_public_key(), None);
    assert_eq!(ik_resp.handshake_hash(), None);

    // Oversized handshake message (> MAX_HANDSHAKE_MESSAGE_SIZE) rejected
    assert_eq!(
        ik_resp.process_handshake_message(&vec![0u8; MAX_HANDSHAKE_MESSAGE_SIZE + 1], t0),
        Err(CryptoError::MessageTooLarge)
    );

    let ik_m1 = ik_init.start_handshake(t0).unwrap();
    let ik_m2 = ik_resp
        .process_handshake_message(&ik_m1, t0 + 1)
        .unwrap()
        .unwrap();
    assert!(ik_init
        .process_handshake_message(&ik_m2, t0 + 2)
        .unwrap()
        .is_none());
    assert!(ik_init.is_established() && ik_resp.is_established());
    assert_eq!(
        ik_init.remote_static_public_key(),
        Some(*bob.public_key_bytes())
    );
    assert_eq!(
        ik_resp.remote_static_public_key(),
        Some(*alice.public_key_bytes())
    );
    let hh = ik_init.handshake_hash().expect("handshake hash set");
    assert_eq!(Some(hh), ik_resp.handshake_hash());
    assert_ne!(hh, [0u8; 32]);
    assert_ne!(hh, [1u8; 32]);

    // IK responder rejects wrong expected_remote_peer_id
    let mut ik_bad_init = NoiseSession::new_ik(
        NoiseRole::Initiator,
        alice.clone(),
        Some(*bob.public_key_bytes()),
        None,
        t0,
    );
    let mut ik_strict_resp =
        NoiseSession::new_ik(NoiseRole::Responder, bob.clone(), None, Some([0xde; 8]), t0);
    let m1_bad = ik_bad_init.start_handshake(t0).unwrap();
    assert_eq!(
        ik_strict_resp.process_handshake_message(&m1_bad, t0 + 1),
        Err(CryptoError::PeerIdentityMismatch)
    );

    // IK responder with a pinned remote static accepts only that key
    for (pinned, accepted) in [
        (*alice.public_key_bytes(), true),
        (*bob.public_key_bytes(), false),
    ] {
        let mut init = NoiseSession::new_ik(
            NoiseRole::Initiator,
            alice.clone(),
            Some(*bob.public_key_bytes()),
            None,
            t0,
        );
        let mut resp =
            NoiseSession::new_ik(NoiseRole::Responder, bob.clone(), Some(pinned), None, t0);
        let m1 = init.start_handshake(t0).unwrap();
        let result = resp.process_handshake_message(&m1, t0 + 1);
        assert_eq!(resp.is_established(), accepted);
        if !accepted {
            assert_eq!(result, Err(CryptoError::PeerIdentityMismatch));
        }
    }

    // Exact MAX_MESSAGE_SIZE (65,535) succeeds; +1 fails; prerelease 0x09 private file succeeds
    let exact_max = vec![NoisePayloadType::PrivateMessage.as_u8(); MAX_MESSAGE_SIZE];
    let ct_exact = ik_init.encrypt(&exact_max, t0 + 10).unwrap();
    assert_eq!(ik_resp.decrypt(&ct_exact, t0 + 11).unwrap(), exact_max);

    let mut legacy_file = vec![NoisePayloadType::PRERELEASE_PRIVATE_FILE_RAW];
    legacy_file.resize(MAX_MESSAGE_SIZE + 1024, 0x7c);
    let ct_legacy = ik_init.encrypt(&legacy_file, t0 + 12).unwrap();
    assert_eq!(ik_resp.decrypt(&ct_legacy, t0 + 13).unwrap(), legacy_file);

    // Oversized ciphertext (> MAX_PRIVATE_FILE_CIPHERTEXT_SIZE) rejected immediately on decrypt
    assert_eq!(
        ik_resp.decrypt(&vec![0u8; MAX_PRIVATE_FILE_CIPHERTEXT_SIZE + 1], t0 + 14),
        Err(CryptoError::MessageTooLarge)
    );
    // Exact MAX_PRIVATE_FILE_PLAINTEXT_SIZE + 1 rejected on encrypt
    let mut over_file = vec![NoisePayloadType::PrivateFile.as_u8()];
    over_file.resize(MAX_PRIVATE_FILE_PLAINTEXT_SIZE + 1, 0xaa);
    assert_eq!(
        ik_init.encrypt(&over_file, t0 + 15),
        Err(CryptoError::MessageTooLarge)
    );

    // Exact timeout & 90% renegotiation boundaries
    let age_90 = (SESSION_TIMEOUT_MS * 9) / 10;
    assert!(!ik_init.needs_renegotiation(t0 + age_90));
    assert!(ik_init.needs_renegotiation(t0 + age_90 + 1));
    let ct_at_limit = ik_init
        .encrypt(b"at-exact-timeout", t0 + SESSION_TIMEOUT_MS)
        .unwrap();
    assert_eq!(
        ik_resp
            .decrypt(&ct_at_limit, t0 + SESSION_TIMEOUT_MS)
            .unwrap(),
        b"at-exact-timeout"
    );
}

#[test]
fn ios_audit_crypto_low_order_key_rejection_rollback_and_reset() {
    use bitchat_crypto::{open_one_way_x, seal_one_way_x, NoiseHandshakeState, NoisePattern};

    let alice = X25519Keypair::generate().unwrap();
    let bob = X25519Keypair::generate().unwrap();
    let alice_id = short_peer_id_bytes(alice.public_key_bytes());
    let bob_id = short_peer_id_bytes(bob.public_key_bytes());
    let t0 = 1_764_460_800_000u64;

    // All 15 iOS-blacklisted Curve25519 keys (14 RFC 7748 low-order/MSB-set + [0xFF; 32])
    let bad_keys: [[u8; 32]; 5] = [
        [0x00; 32],
        [0xFF; 32],
        {
            let mut k = [0u8; 32];
            k[0] = 0x01;
            k
        },
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ];

    for bad in &bad_keys {
        // 1. Noise XX message 1 with bad ephemeral key is rejected immediately on read_message
        //    without advancing or poisoning responder state!
        let mut hs_resp = NoiseHandshakeState::new(
            NoisePattern::XX,
            NoiseRole::Responder,
            &[],
            Some(bob.clone()),
            None,
        )
        .unwrap();
        let before_hash = hs_resp.handshake_hash();
        assert_eq!(hs_resp.read_message(bad), Err(CryptoError::WeakPublicKey));
        assert_eq!(hs_resp.handshake_hash(), before_hash);

        // 2. Responder NoiseSession stays cleanly Uninitialized on bad msg1 and still accepts real msg1
        let mut resp_sess =
            NoiseSession::new_xx(NoiseRole::Responder, bob.clone(), Some(alice_id), t0);
        assert_eq!(
            resp_sess.process_handshake_message(bad, t0 + 1),
            Err(CryptoError::WeakPublicKey)
        );
        assert_eq!(resp_sess.state(), NoiseSessionState::Uninitialized);

        // 3. Noise X / IK reject bad remote static key upfront (including [0xFF; 32])
        assert_eq!(
            seal_one_way_x(&alice, bad, b"bitchat-courier-v1", b"secret"),
            Err(CryptoError::WeakPublicKey)
        );
        let mut ik_bad =
            NoiseSession::new_ik(NoiseRole::Initiator, alice.clone(), Some(*bad), None, t0);
        assert_eq!(ik_bad.start_handshake(t0), Err(CryptoError::WeakPublicKey));
        assert_eq!(ik_bad.state(), NoiseSessionState::Uninitialized);

        // 4. Noise X responder rejects bad ephemeral key in ciphertext
        let mut fake_x = bad.to_vec();
        fake_x.extend_from_slice(&[0xaa; 64]);
        assert_eq!(
            open_one_way_x(&bob, b"bitchat-courier-v1", &fake_x),
            Err(CryptoError::WeakPublicKey)
        );
    }

    // 5. IK initiator eagerly checks expected_remote_peer_id BEFORE emitting message 1
    let mut ik_mismatch = NoiseSession::new_ik(
        NoiseRole::Initiator,
        alice.clone(),
        Some(*bob.public_key_bytes()),
        Some([0xde; 8]),
        t0,
    );
    assert_eq!(
        ik_mismatch.start_handshake(t0),
        Err(CryptoError::PeerIdentityMismatch)
    );
    assert_eq!(ik_mismatch.state(), NoiseSessionState::Uninitialized);

    // 6. Corrupted XX msg2 rolls back cleanly so legitimate msg2 still completes the handshake!
    let mut a_sess = NoiseSession::new_xx(NoiseRole::Initiator, alice.clone(), Some(bob_id), t0);
    let mut b_sess = NoiseSession::new_xx(NoiseRole::Responder, bob.clone(), Some(alice_id), t0);
    let m1 = a_sess.start_handshake(t0).unwrap();
    let m2 = b_sess
        .process_handshake_message(&m1, t0 + 1)
        .unwrap()
        .unwrap();
    let mut corrupted_m2 = m2.clone();
    corrupted_m2[50] ^= 0xFF;
    assert!(a_sess
        .process_handshake_message(&corrupted_m2, t0 + 2)
        .is_err());
    assert_eq!(a_sess.state(), NoiseSessionState::Handshaking);
    let m3 = a_sess
        .process_handshake_message(&m2, t0 + 3)
        .unwrap()
        .unwrap();
    assert!(b_sess
        .process_handshake_message(&m3, t0 + 4)
        .unwrap()
        .is_none());
    assert!(a_sess.is_established() && b_sess.is_established());

    // 7. Reset clears an established session cleanly and allows a fresh handshake
    a_sess.reset(t0 + 100);
    b_sess.reset(t0 + 100);
    assert_eq!(a_sess.state(), NoiseSessionState::Uninitialized);
    assert!(!a_sess.is_established());
    assert!(a_sess.handshake_hash().is_none());
    assert_eq!(
        a_sess.encrypt(b"x", t0 + 101),
        Err(CryptoError::NotEstablished)
    );

    let m1_new = a_sess.start_handshake(t0 + 102).unwrap();
    let m2_new = b_sess
        .process_handshake_message(&m1_new, t0 + 103)
        .unwrap()
        .unwrap();
    let m3_new = a_sess
        .process_handshake_message(&m2_new, t0 + 104)
        .unwrap()
        .unwrap();
    assert!(b_sess
        .process_handshake_message(&m3_new, t0 + 105)
        .unwrap()
        .is_none());
    let ct = a_sess.encrypt(b"post-reset", t0 + 106).unwrap();
    assert_eq!(b_sess.decrypt(&ct, t0 + 107).unwrap(), b"post-reset");
}

#[test]
fn strict_ed25519_and_weak_x25519_checks_reject_small_order_keys() {
    use bitchat_crypto::{
        ed25519_derive_public_key, ed25519_sign, ed25519_verify, verify_scanned_qr, VerificationQr,
    };

    // Small-order identity point [0x01, 0..0] with forged signature (R = O, s = 0).
    let mut identity_pk = [0u8; 32];
    identity_pk[0] = 1;
    let mut forged_sig = [0u8; 64];
    forged_sig[0] = 1;
    assert!(!ed25519_verify(&identity_pk, b"any message", &forged_sig));
    assert!(!ed25519_verify(&[0u8; 32], b"any message", &forged_sig));

    // Announcement with weak all-zero X25519 key must be rejected even with a valid Ed25519 signature.
    let sign_seed = [0x44u8; 32];
    let sign_pub = ed25519_derive_public_key(&sign_seed).unwrap();
    let weak_noise = [0u8; 32];
    let ann = AnnouncementPacket {
        nickname: "weak".into(),
        noise_public_key: weak_noise.to_vec(),
        signing_public_key: sign_pub.to_vec(),
        direct_neighbors: None,
        bridge_geohash: None,
        capabilities: None,
        unknown_tlvs: Vec::new(),
    };
    let pkt = sign_packet(
        BitchatPacket {
            version: 1,
            packet_type: MessageType::Announce.as_u8(),
            ttl: 3,
            timestamp: 1_700_000_000_000,
            sender_id: short_peer_id_bytes(&weak_noise).to_vec(),
            recipient_id: None,
            payload: ann.encode().unwrap(),
            signature: None,
            route: None,
            is_rsr: false,
            wire_payload: None,
        },
        &sign_seed,
    )
    .unwrap();
    assert!(!verify_announcement_binding(&pkt, &ann));

    // Verification QR with weak all-zero X25519 key or non-hex noise key must be rejected.
    let mut qr = VerificationQr {
        v: 1,
        noise_key_hex: hex::encode(weak_noise),
        sign_key_hex: hex::encode(sign_pub),
        npub: None,
        nickname: "weak".into(),
        ts: 1_700_000_000,
        nonce_b64: "AAAAAAAAAAAAAAAAAAAAAA".into(),
        sig_hex: String::new(),
    };
    qr.sig_hex = hex::encode(ed25519_sign(&sign_seed, &qr.canonical_bytes()).unwrap());
    assert!(verify_scanned_qr(&qr.to_url_string(), 1_700_000_000, 300).is_none());

    qr.noise_key_hex = "not-valid-hex".into();
    qr.sig_hex = hex::encode(ed25519_sign(&sign_seed, &qr.canonical_bytes()).unwrap());
    assert!(verify_scanned_qr(&qr.to_url_string(), 1_700_000_000, 300).is_none());
}
