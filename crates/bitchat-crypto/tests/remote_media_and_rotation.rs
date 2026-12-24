use bitchat_crypto::{
    courier_candidate_tags, courier_epoch_day, courier_recipient_tag, current_rotating_peer_id,
    ed25519_sign, open_remote_media, pack_recognition_tag_block, peer_recognition_key,
    peer_recognition_tag, peer_rotation_binding_message, peer_rotation_epoch,
    recognition_block_matches, seal_remote_media, seal_remote_media_with_key_and_nonce,
    verify_prekey_bundle, Ed25519Keypair, RemoteMediaError, X25519Keypair,
    REMOTE_MEDIA_OVERHEAD_BYTES,
};
use bitchat_wire::{
    PrekeyBundle, PrekeyEntry, RemoteMediaDescriptor, REMOTE_MEDIA_MAX_PLAINTEXT_BYTES,
};

#[test]
fn remote_media_opens_ios_cryptokit_golden_fixture_and_rejects_tampering() {
    // Exact synthetic blob sealed with Apple CryptoKit (from bitchat-android RemoteMediaFixture)
    let blob = hex::decode(
        "a0a1a2a3a4a5a6a7a8a9aaab956112592dae76d60145eab66313a1c50db93adc09aa08c68ff3daeb8d6ea6",
    )
    .unwrap();
    let ios_marker = concat!(
        "[bitchat-media:v1:eyJoIjoiMWQwODJkODY2ZjQ1OWM4ZWJlZDk1YzI0NDJlYWU1ZGYzYTM2OTMxOTcxN2ZmZD",
        "BmNDMxNWRiMzgwYjkyNmM0OSIsImsiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R4QVJFaE1VRlJZWEdCa2FHeHdkSG",
        "g4IiwibSI6ImltYWdlXC9qcGVnIiwibiI6InBob3RvLmpwZyIsInAiOiI2OTA3NThlMjk2MDlkZWViMjU2MTE0ZT",
        "I2OGJkMWVkZThjNGU3N2ViMjQwNjA0NGU0OTQzNDMzYTUyYTg1OThkIiwicyI6MTUsInUiOiJodHRwczpcL1wvbW",
        "VkaWEuZXhhbXBsZS5jb21cLzFkMDgyZDg2NmY0NTljOGViZWQ5NWMyNDQyZWFlNWRmM2EzNjkzMTk3MTdmZmQwZj",
        "QzMTVkYjM4MGI5MjZjNDkuYmluIiwidiI6MX0]"
    );
    let desc = RemoteMediaDescriptor::parse(ios_marker).unwrap();

    // Open iOS blob
    let opened = open_remote_media(&blob, &desc).unwrap();
    assert_eq!(opened, b"synthetic media");

    // Re-sealing with same key & nonce produces byte-for-byte identical Apple CryptoKit ciphertext
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce: [u8; 12] = core::array::from_fn(|i| 0xa0 + i as u8);
    let deterministic =
        seal_remote_media_with_key_and_nonce(b"synthetic media", &key, &nonce).unwrap();
    assert_eq!(deterministic.blob, blob);
    assert_eq!(deterministic.cipher_sha256, desc.cipher_sha256);
    assert_eq!(deterministic.plain_sha256, desc.plain_sha256);

    // Tamper checks
    let mut bad_blob = blob.clone();
    bad_blob[20] ^= 0x01;
    assert_eq!(
        open_remote_media(&bad_blob, &desc),
        Err(RemoteMediaError::CipherHashMismatch)
    );
    assert_eq!(
        open_remote_media(&blob[..blob.len() - 1], &desc),
        Err(RemoteMediaError::SizeMismatch)
    );
    let wrong_plain_hash = RemoteMediaDescriptor {
        plain_sha256: "0".repeat(64),
        ..desc.clone()
    };
    assert_eq!(
        open_remote_media(&blob, &wrong_plain_hash),
        Err(RemoteMediaError::PlainHashMismatch)
    );

    // Random seal/open roundtrip + size limit enforcement
    let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let sealed = seal_remote_media(&payload).unwrap();
    assert_eq!(
        sealed.blob.len(),
        payload.len() + REMOTE_MEDIA_OVERHEAD_BYTES
    );
    let blob_copy = sealed.blob.clone();
    let d2 = sealed.into_descriptor(
        "https://media.example.com/a.bin".into(),
        "image/jpeg".into(),
        "a.jpg".into(),
    );
    assert_eq!(open_remote_media(&blob_copy, &d2).unwrap(), payload);

    assert_eq!(seal_remote_media(&[]), Err(RemoteMediaError::EmptyPayload));
    assert_eq!(
        seal_remote_media(&vec![0u8; REMOTE_MEDIA_MAX_PLAINTEXT_BYTES + 1]),
        Err(RemoteMediaError::PayloadTooLarge)
    );
}

#[test]
fn courier_tags_prekey_bundle_verify_and_peer_id_rotation() {
    let alice_noise = X25519Keypair::generate().unwrap();
    let bob_noise = X25519Keypair::generate().unwrap();
    let alice_sign = Ed25519Keypair::generate().unwrap();

    // Courier tags rotate daily & candidate_tags includes [day-1, day, day+1]
    let ts = 1_764_460_800u64;
    let day = courier_epoch_day(ts);
    let tag = courier_recipient_tag(alice_noise.public_key_bytes(), day);
    let cands = courier_candidate_tags(alice_noise.public_key_bytes(), ts);
    assert_eq!(cands[1], tag);
    assert_ne!(cands[0], cands[1]);
    assert_ne!(cands[1], cands[2]);

    // PrekeyBundle sign & verify
    let mut bundle = PrekeyBundle {
        noise_static_public_key: *alice_noise.public_key_bytes(),
        prekeys: vec![PrekeyEntry {
            id: 1,
            public_key: *bob_noise.public_key_bytes(),
        }],
        generated_at: ts * 1_000,
        signature: [0u8; 64],
    };
    bundle.signature = ed25519_sign(alice_sign.seed_bytes(), &bundle.signable_bytes()).unwrap();
    assert!(verify_prekey_bundle(&bundle, alice_sign.public_key_bytes()));
    bundle.generated_at += 1;
    assert!(!verify_prekey_bundle(
        &bundle,
        alice_sign.public_key_bytes()
    ));

    // PeerIDRotation: directional recognition tags & constant-time block matching across ±1 epoch
    let shared_ab = bitchat_crypto::x25519_dh(
        alice_noise.private_key_bytes(),
        bob_noise.public_key_bytes(),
    )
    .unwrap();
    let shared_ba = bitchat_crypto::x25519_dh(
        bob_noise.private_key_bytes(),
        alice_noise.public_key_bytes(),
    )
    .unwrap();
    assert_eq!(shared_ab, shared_ba);

    let rkey = peer_recognition_key(&shared_ab);
    let ep = peer_rotation_epoch(ts);
    let alice_pid = current_rotating_peer_id(alice_noise.private_key_bytes(), ts);
    let tag_a_to_b = peer_recognition_tag(
        &rkey,
        ep,
        alice_noise.public_key_bytes(),
        bob_noise.public_key_bytes(),
        &alice_pid,
    );
    let tag_b_to_a = peer_recognition_tag(
        &rkey,
        ep,
        bob_noise.public_key_bytes(),
        alice_noise.public_key_bytes(),
        &alice_pid,
    );
    assert_ne!(tag_a_to_b, tag_b_to_a);

    let block = pack_recognition_tag_block(&[tag_a_to_b]).unwrap();
    // A lone tag must be able to land in any slot, not only the first.
    let slots_used: std::collections::HashSet<usize> = (0..200)
        .map(|_| {
            let block = pack_recognition_tag_block(&[tag_a_to_b]).unwrap();
            block.chunks(8).position(|slot| slot == tag_a_to_b).unwrap()
        })
        .collect();
    assert!(slots_used.len() > 4, "{slots_used:?}");
    assert!(recognition_block_matches(
        &block,
        &rkey,
        alice_noise.public_key_bytes(),
        bob_noise.public_key_bytes(),
        &alice_pid,
        ts,
    ));
    // Reversed direction must NOT match
    assert!(!recognition_block_matches(
        &block,
        &rkey,
        bob_noise.public_key_bytes(),
        alice_noise.public_key_bytes(),
        &alice_pid,
        ts,
    ));
    // Adjacent epoch (+1 hour) still matches via ±1 window; +2 hours does not
    assert!(recognition_block_matches(
        &block,
        &rkey,
        alice_noise.public_key_bytes(),
        bob_noise.public_key_bytes(),
        &alice_pid,
        ts + 3_600,
    ));
    assert!(!recognition_block_matches(
        &block,
        &rkey,
        alice_noise.public_key_bytes(),
        bob_noise.public_key_bytes(),
        &alice_pid,
        ts + 7_200,
    ));

    let binding = peer_rotation_binding_message(ep, &alice_pid, alice_noise.public_key_bytes());
    assert_eq!(
        binding.len(),
        b"bitchat-peerid-binding-v1".len() + 4 + 8 + 32
    );
}

#[test]
fn courier_v1_and_prekey_v2_noise_x_sealing_and_prologue_binding() {
    use bitchat_crypto::{
        open_courier_payload, open_prekey_payload, prekey_envelope_prologue, seal_courier_payload,
        seal_prekey_payload, CryptoError, PREKEY_ENVELOPE_PROLOGUE_LEN,
    };

    let alice = X25519Keypair::generate().unwrap();
    let bob = X25519Keypair::generate().unwrap();
    let bob_prekey = X25519Keypair::generate().unwrap();

    // v1 static-key courier payload roundtrip & wrong-recipient rejection.
    let ct_v1 = seal_courier_payload(&alice, bob.public_key_bytes(), b"courier-v1-body").unwrap();
    let (pt_v1, sender_pk) = open_courier_payload(&bob, &ct_v1).unwrap();
    assert_eq!(pt_v1, b"courier-v1-body");
    assert_eq!(sender_pk, *alice.public_key_bytes());
    assert!(open_courier_payload(&alice, &ct_v1).is_err());

    // v2 one-time-prekey payload binds exact 53-byte prologue (prefix || prekey_id BE32 || static_pk32).
    let pro = prekey_envelope_prologue(42, bob.public_key_bytes());
    assert_eq!(pro.len(), PREKEY_ENVELOPE_PROLOGUE_LEN);
    assert_eq!(&pro[..17], b"bitchat-prekey-v2");
    assert_eq!(&pro[17..21], &42u32.to_be_bytes());
    assert_eq!(&pro[21..53], bob.public_key_bytes());

    let ct_v2 = seal_prekey_payload(
        &alice,
        bob_prekey.public_key_bytes(),
        42,
        bob.public_key_bytes(),
        b"prekey-v2-body",
    )
    .unwrap();
    let (pt_v2, sender_pk2) =
        open_prekey_payload(&bob_prekey, 42, bob.public_key_bytes(), &ct_v2).unwrap();
    assert_eq!(pt_v2, b"prekey-v2-body");
    assert_eq!(sender_pk2, *alice.public_key_bytes());

    // Mismatched prekey_id or mismatched recipient static key MUST fail AEAD decryption!
    assert!(open_prekey_payload(&bob_prekey, 43, bob.public_key_bytes(), &ct_v2).is_err());
    assert!(open_prekey_payload(&bob_prekey, 42, alice.public_key_bytes(), &ct_v2).is_err());

    // All-zero (weak) public keys fail closed.
    assert_eq!(
        seal_prekey_payload(&alice, &[0u8; 32], 1, bob.public_key_bytes(), b"x"),
        Err(CryptoError::WeakPublicKey)
    );
    assert_eq!(
        seal_prekey_payload(&alice, bob_prekey.public_key_bytes(), 1, &[0u8; 32], b"x"),
        Err(CryptoError::WeakPublicKey)
    );

    // sign_prekey_bundle signs valid bundles and rejects weak keys / empty / duplicate IDs.
    let sign_kp = Ed25519Keypair::generate().unwrap();
    let signed = bitchat_crypto::sign_prekey_bundle(
        *bob.public_key_bytes(),
        vec![PrekeyEntry {
            id: 7,
            public_key: *bob_prekey.public_key_bytes(),
        }],
        1_700_000_000_000,
        sign_kp.seed_bytes(),
    )
    .unwrap();
    assert!(verify_prekey_bundle(&signed, sign_kp.public_key_bytes()));
    assert_eq!(
        bitchat_crypto::sign_prekey_bundle(
            *bob.public_key_bytes(),
            vec![PrekeyEntry {
                id: 7,
                public_key: [0u8; 32],
            }],
            1_700_000_000_000,
            sign_kp.seed_bytes(),
        ),
        Err(CryptoError::WeakPublicKey)
    );
}
