use std::fs;
use std::path::PathBuf;

use bitchat_crypto::{
    is_qr_timestamp_fresh, open_one_way_x, seal_one_way_x, NoiseCipherState, NoiseHandshakeState,
    NoisePattern, NoiseRole, X25519Keypair, DEFAULT_QR_MAX_SKEW_SECS,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct NoiseTestVector {
    protocol_name: String,
    init_prologue: String,
    init_static: String,
    init_ephemeral: String,
    resp_prologue: String,
    resp_static: String,
    resp_ephemeral: String,
    handshake_hash: Option<String>,
    messages: Vec<NoiseVectorMessage>,
}

#[derive(Deserialize)]
struct NoiseVectorMessage {
    payload: String,
    ciphertext: String,
}

fn load_noise_vectors() -> Vec<NoiseTestVector> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/noise-test-vectors.json");
    let raw = fs::read_to_string(&path).expect("read noise-test-vectors.json");
    serde_json::from_str(&raw).expect("parse noise-test-vectors.json")
}

#[test]
fn official_noise_xx_test_vectors_match_byte_for_byte() {
    let vectors = load_noise_vectors();
    assert_eq!(vectors.len(), 2);

    for (idx, vec) in vectors.iter().enumerate() {
        assert_eq!(vec.protocol_name, NoisePattern::XX.protocol_name());

        let init_prologue = hex::decode(&vec.init_prologue).unwrap();
        let resp_prologue = hex::decode(&vec.resp_prologue).unwrap();
        let init_static =
            X25519Keypair::from_private_key(&hex::decode(&vec.init_static).unwrap()).unwrap();
        let init_eph =
            X25519Keypair::from_private_key(&hex::decode(&vec.init_ephemeral).unwrap()).unwrap();
        let resp_static =
            X25519Keypair::from_private_key(&hex::decode(&vec.resp_static).unwrap()).unwrap();
        let resp_eph =
            X25519Keypair::from_private_key(&hex::decode(&vec.resp_ephemeral).unwrap()).unwrap();

        let mut initiator = NoiseHandshakeState::new_with_fixed_ephemeral(
            NoisePattern::XX,
            NoiseRole::Initiator,
            &init_prologue,
            Some(init_static),
            None,
            Some(init_eph),
        )
        .unwrap();

        let mut responder = NoiseHandshakeState::new_with_fixed_ephemeral(
            NoisePattern::XX,
            NoiseRole::Responder,
            &resp_prologue,
            Some(resp_static),
            None,
            Some(resp_eph),
        )
        .unwrap();

        // Handshake messages 0, 1, 2
        for (m_idx, msg) in vec.messages[..3].iter().enumerate() {
            let payload = hex::decode(&msg.payload).unwrap();
            let expected_ct = hex::decode(&msg.ciphertext).unwrap();

            if m_idx.is_multiple_of(2) {
                let ct = initiator.write_message(&payload).unwrap();
                assert_eq!(ct, expected_ct, "vector {idx} handshake msg {m_idx} write");
                let pt = responder.read_message(&ct).unwrap();
                assert_eq!(pt, payload, "vector {idx} handshake msg {m_idx} read");
            } else {
                let ct = responder.write_message(&payload).unwrap();
                assert_eq!(ct, expected_ct, "vector {idx} handshake msg {m_idx} write");
                let pt = initiator.read_message(&ct).unwrap();
                assert_eq!(pt, payload, "vector {idx} handshake msg {m_idx} read");
            }
        }

        assert!(initiator.is_complete());
        assert!(responder.is_complete());
        assert_eq!(initiator.handshake_hash(), responder.handshake_hash());
        if let Some(expected_h) = &vec.handshake_hash {
            assert_eq!(hex::encode(initiator.handshake_hash()), *expected_h);
        }

        // Standard Noise transport mode (use_extracted_nonce = false) for official vector messages 3+
        let mut init_pair = initiator.into_transport(false).unwrap();
        let mut resp_pair = responder.into_transport(false).unwrap();

        for (offset, msg) in vec.messages[3..].iter().enumerate() {
            let payload = hex::decode(&msg.payload).unwrap();
            let expected_ct = hex::decode(&msg.ciphertext).unwrap();
            let m_idx = 3 + offset;

            // Message 3 is responder -> initiator (index 3 is odd), message 4 initiator -> responder, etc.
            if m_idx % 2 == 1 {
                let ct = resp_pair
                    .send_cipher
                    .encrypt_with_ad(&[], &payload)
                    .unwrap();
                assert_eq!(ct, expected_ct, "vector {idx} transport msg {m_idx} write");
                let pt = init_pair.receive_cipher.decrypt_with_ad(&[], &ct).unwrap();
                assert_eq!(pt, payload, "vector {idx} transport msg {m_idx} read");
            } else {
                let ct = init_pair
                    .send_cipher
                    .encrypt_with_ad(&[], &payload)
                    .unwrap();
                assert_eq!(ct, expected_ct, "vector {idx} transport msg {m_idx} write");
                let pt = resp_pair.receive_cipher.decrypt_with_ad(&[], &ct).unwrap();
                assert_eq!(pt, payload, "vector {idx} transport msg {m_idx} read");
            }
        }
    }
}

#[test]
fn noise_ik_nk_x_patterns_and_rekey_work_end_to_end() {
    let alice = X25519Keypair::generate().unwrap();
    let bob = X25519Keypair::generate().unwrap();

    // 1. Noise_IK
    let mut init_ik = NoiseHandshakeState::new(
        NoisePattern::IK,
        NoiseRole::Initiator,
        b"bitchat-ik",
        Some(alice.clone()),
        Some(*bob.public_key_bytes()),
    )
    .unwrap();
    let mut resp_ik = NoiseHandshakeState::new(
        NoisePattern::IK,
        NoiseRole::Responder,
        b"bitchat-ik",
        Some(bob.clone()),
        None,
    )
    .unwrap();
    let m1 = init_ik.write_message(b"hello ik").unwrap();
    assert_eq!(resp_ik.read_message(&m1).unwrap(), b"hello ik");
    let m2 = resp_ik.write_message(b"ack ik").unwrap();
    assert_eq!(init_ik.read_message(&m2).unwrap(), b"ack ik");
    assert_eq!(init_ik.handshake_hash(), resp_ik.handshake_hash());
    assert_eq!(
        resp_ik.remote_static_public_key(),
        Some(*alice.public_key_bytes())
    );

    let mut ti = init_ik.into_transport(true).unwrap();
    let mut tr = resp_ik.into_transport(true).unwrap();
    let ct = ti
        .send_cipher
        .encrypt_with_ad(&[], b"ik transport")
        .unwrap();
    assert_eq!(
        tr.receive_cipher.decrypt_with_ad(&[], &ct).unwrap(),
        b"ik transport"
    );

    // 2. Noise_NK
    let mut init_nk = NoiseHandshakeState::new(
        NoisePattern::NK,
        NoiseRole::Initiator,
        b"bitchat-nk",
        None,
        Some(*bob.public_key_bytes()),
    )
    .unwrap();
    let mut resp_nk = NoiseHandshakeState::new(
        NoisePattern::NK,
        NoiseRole::Responder,
        b"bitchat-nk",
        Some(bob.clone()),
        None,
    )
    .unwrap();
    let nk1 = init_nk.write_message(b"anon hello").unwrap();
    assert_eq!(resp_nk.read_message(&nk1).unwrap(), b"anon hello");
    let nk2 = resp_nk.write_message(b"anon ack").unwrap();
    assert_eq!(init_nk.read_message(&nk2).unwrap(), b"anon ack");
    assert_eq!(init_nk.handshake_hash(), resp_nk.handshake_hash());

    // 3. One-way Noise_X (using canonical BitChat courier prologue)
    let sealed = seal_one_way_x(
        &alice,
        bob.public_key_bytes(),
        b"bitchat-courier-v1",
        b"drop payload",
    )
    .unwrap();
    let (opened, sender_pub) = open_one_way_x(&bob, b"bitchat-courier-v1", &sealed).unwrap();
    assert_eq!(opened, b"drop payload");
    assert_eq!(sender_pub, *alice.public_key_bytes());
    // Wrong prologue fails authentication
    assert!(open_one_way_x(&bob, b"wrong-prologue", &sealed).is_err());

    // 4. CipherState rekey changes key deterministically on both sides
    let mut c_send = NoiseCipherState::with_key([0x77; 32], true);
    let mut c_recv = NoiseCipherState::with_key([0x77; 32], true);
    c_send.rekey().unwrap();
    c_recv.rekey().unwrap();
    let rekeyed_ct = c_send.encrypt_with_ad(&[], b"after rekey").unwrap();
    assert_eq!(
        c_recv.decrypt_with_ad(&[], &rekeyed_ct).unwrap(),
        b"after rekey"
    );
    // Un-rekeyed cipher fails to decrypt
    let mut c_old = NoiseCipherState::with_key([0x77; 32], true);
    assert!(c_old.decrypt_with_ad(&[], &rekeyed_ct).is_err());
}

#[test]
fn verification_qr_freshness_fixed_vectors_match_spec() {
    // Fixed vectors from docs/NOISE_PEER_ID_BINDING.md at synthetic now = 1_700_000_000
    let now = 1_700_000_000i64;
    assert_eq!(DEFAULT_QR_MAX_SKEW_SECS, 300);

    assert!(is_qr_timestamp_fresh(
        1_699_999_700,
        now,
        DEFAULT_QR_MAX_SKEW_SECS
    ));
    assert!(is_qr_timestamp_fresh(
        1_700_000_300,
        now,
        DEFAULT_QR_MAX_SKEW_SECS
    ));
    assert!(!is_qr_timestamp_fresh(
        1_699_999_699,
        now,
        DEFAULT_QR_MAX_SKEW_SECS
    ));
    assert!(!is_qr_timestamp_fresh(
        1_700_000_301,
        now,
        DEFAULT_QR_MAX_SKEW_SECS
    ));
    assert!(!is_qr_timestamp_fresh(
        i64::MIN,
        now,
        DEFAULT_QR_MAX_SKEW_SECS
    ));
    assert!(!is_qr_timestamp_fresh(
        i64::MAX,
        now,
        DEFAULT_QR_MAX_SKEW_SECS
    ));
    assert!(!is_qr_timestamp_fresh(now, now, -1));
}
