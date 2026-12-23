use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bitchat_nostr::{
    encode_npub, friend_invite_ed25519_binding_digest, friend_invite_sign_binding,
    friend_invite_verify_binding, friend_invite_verify_ed25519_binding, generate_keypair,
    parse_remote_media_strict_https, validate_remote_https_url, FavoriteControlMessage,
};
use ed25519_dalek::{Signer, SigningKey};

#[test]
fn friend_invite_cross_key_bindings_and_favorite_control_messages() {
    let nostr_kp = generate_keypair().unwrap();
    let nostr_priv: [u8; 32] = hex::decode(&nostr_kp.private_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let nostr_pub: [u8; 32] = hex::decode(&nostr_kp.public_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let npub = encode_npub(&nostr_pub).unwrap();

    let noise_pk = [0x11u8; 32];
    let ed_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let ed_pk: [u8; 32] = ed_sk.verifying_key().to_bytes();

    // 1. BIP-340 Schnorr binding by Nostr key over (noise_pk, signing_pk)
    let schnorr_sig = friend_invite_sign_binding(&nostr_priv, &noise_pk, &ed_pk).unwrap();
    assert!(friend_invite_verify_binding(
        &noise_pk,
        &ed_pk,
        &npub,
        &schnorr_sig
    ));
    let mut bad_noise = noise_pk;
    bad_noise[0] ^= 0xff;
    assert!(!friend_invite_verify_binding(
        &bad_noise,
        &ed_pk,
        &npub,
        &schnorr_sig
    ));

    // 2. Ed25519 bidirectional co-signature over (noise_pk, signing_pk, xonly_nostr_pk)
    let ed_digest = friend_invite_ed25519_binding_digest(&noise_pk, &ed_pk, &npub).unwrap();
    let ed_sig = ed_sk.sign(&ed_digest).to_bytes();
    assert!(friend_invite_verify_ed25519_binding(
        &noise_pk,
        &ed_pk,
        &npub,
        &ed_sig
    ));

    // 3. FavoriteControlMessage legacy & extended co-signed formats
    let legacy = FavoriteControlMessage::encode(true, Some(&npub));
    assert_eq!(legacy, format!("[FAVORITED]:{npub}"));
    let parsed_legacy = FavoriteControlMessage::parse(&legacy).unwrap();
    assert!(parsed_legacy.is_favorite);
    assert_eq!(parsed_legacy.npub.as_deref(), Some(npub.as_str()));
    assert!(parsed_legacy.binding_signature.is_none());

    // Hex pubkey normalizes to npub
    let hex_fav = format!("[UNFAVORITED]:{}", nostr_kp.public_key_hex);
    let parsed_hex = FavoriteControlMessage::parse(&hex_fav).unwrap();
    assert!(!parsed_hex.is_favorite);
    assert_eq!(parsed_hex.npub.as_deref(), Some(npub.as_str()));

    // Extended co-signed [FAVORITED] acceptance parses and validates BOTH signatures
    let extended = format!(
        "[FAVORITED]:{}:{}:{}:{}:ed25519={}",
        npub,
        URL_SAFE_NO_PAD.encode(noise_pk),
        URL_SAFE_NO_PAD.encode(ed_pk),
        URL_SAFE_NO_PAD.encode(schnorr_sig),
        URL_SAFE_NO_PAD.encode(ed_sig),
    );
    let parsed_ext = FavoriteControlMessage::parse(&extended).unwrap();
    assert!(parsed_ext.is_favorite);
    assert_eq!(parsed_ext.npub.as_deref(), Some(npub.as_str()));
    assert_eq!(parsed_ext.noise_public_key, Some(noise_pk));
    assert_eq!(parsed_ext.signing_public_key, Some(ed_pk));
    assert_eq!(parsed_ext.binding_signature, Some(schnorr_sig));
    assert_eq!(parsed_ext.ed25519_binding_signature, Some(ed_sig));
}

#[test]
fn remote_https_ssrf_guard_and_strict_remote_media_marker() {
    assert!(validate_remote_https_url("https://blossom.primal.net/abc.bin").is_some());
    assert!(validate_remote_https_url("http://blossom.primal.net/abc.bin").is_none());
    assert!(validate_remote_https_url("https://127.0.0.1/secret").is_none());
    assert!(validate_remote_https_url("https://169.254.169.254/latest/meta-data").is_none());
    assert!(validate_remote_https_url("https://localhost./a").is_none());
    assert!(validate_remote_https_url("https://user:pass@blossom.primal.net/a").is_none());
    assert!(validate_remote_https_url("https://hidden.onion/a").is_none());

    let ios_marker = concat!(
        "[bitchat-media:v1:eyJoIjoiMWQwODJkODY2ZjQ1OWM4ZWJlZDk1YzI0NDJlYWU1ZGYzYTM2OTMxOTcxN2ZmZD",
        "BmNDMxNWRiMzgwYjkyNmM0OSIsImsiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R4QVJFaE1VRlJZWEdCa2FHeHdkSG",
        "g4IiwibSI6ImltYWdlXC9qcGVnIiwibiI6InBob3RvLmpwZyIsInAiOiI2OTA3NThlMjk2MDlkZWViMjU2MTE0ZT",
        "I2OGJkMWVkZThjNGU3N2ViMjQwNjA0NGU0OTQzNDMzYTUyYTg1OThkIiwicyI6MTUsInUiOiJodHRwczpcL1wvbW",
        "VkaWEuZXhhbXBsZS5jb21cLzFkMDgyZDg2NmY0NTljOGViZWQ5NWMyNDQyZWFlNWRmM2EzNjkzMTk3MTdmZmQwZj",
        "QzMTVkYjM4MGI5MjZjNDkuYmluIiwidiI6MX0]"
    );
    assert!(parse_remote_media_strict_https(ios_marker).is_some());
}
