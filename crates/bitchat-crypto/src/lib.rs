pub mod board;
pub mod cashu;
pub mod channel_encryption;
pub mod cipher;
pub mod error;
pub mod groups;
pub mod handshake;
pub mod identity_backup;
pub mod keys;
pub mod peer_rotation;
pub mod remote_media;
pub mod scrypt;
pub mod sealed_envelope;
pub mod session;
pub mod session_manager;
pub mod symmetric;
pub mod triband;
pub mod verification;
pub mod vouch;

#[cfg(kani)]
mod kani_proofs;

pub use board::{
    sign_board_post, sign_board_tombstone, verify_board_post, verify_board_tombstone,
    verify_board_wire,
};
pub use cashu::{
    cashu_blind_message, cashu_create_dleq_proof, cashu_hash_to_curve, cashu_secret_point_y_hex,
    cashu_sign_blinded_message, cashu_split_amount_to_denominations, cashu_unblind_signature,
    cashu_unblind_verified_proof, cashu_verify_blind_signature_dleq, cashu_verify_dleq,
    cashu_verify_proof_with_mint_key, CashuBlindedDraft, CashuCryptoError,
    CASHU_HASH_TO_CURVE_DOMAIN, CASHU_HASH_TO_CURVE_MAX_ATTEMPTS,
};
pub use channel_encryption::{
    channel_key_commitment, constant_time_ascii_eq_ignore_case, create_channel_key_packet,
    decrypt_channel_message_with_key, derive_channel_key, encrypt_channel_message_with_key,
    encrypt_channel_message_with_key_and_nonce, is_valid_channel_ciphertext_len,
    pbkdf2_hmac_sha256, process_channel_key_packet, verify_channel_key_commitment,
    ChannelEncryptionError, ChannelEncryptionStore, ChannelKeyPacket, CHANNEL_CIPHERTEXT_MIN_BYTES,
    CHANNEL_GCM_NONCE_BYTES, CHANNEL_GCM_TAG_BYTES, CHANNEL_KEY_BYTES, CHANNEL_PBKDF2_ITERATIONS,
};
pub use cipher::{
    NoiseCipherState, POLY1305_TAG_BYTES, REPLAY_WINDOW_SIZE, TRANSPORT_CIPHERTEXT_OVERHEAD,
    TRANSPORT_NONCE_BYTES,
};
pub use error::CryptoError;
pub use groups::{
    evaluate_group_state_transition, group_message_signing_preimages,
    group_should_include_nostr_binding, group_state_signing_preimages, make_group_nostr_binding,
    make_group_nostr_binding_with_ed25519_sig, open_group_message, seal_group_message,
    seal_group_message_with_signatures, sign_group_key_sync_request, sign_group_state,
    verify_group_key_sync_request, verify_group_nostr_binding, verify_group_state,
    GroupCryptoError, GroupMessagePlaintext, GroupMessageSigningPreimages,
    GroupStateSigningPreimages, GroupStateTransitionDecision, SignedNostrBinding,
};
pub use handshake::{NoiseHandshakeState, NoisePattern, NoiseRole, NoiseTransportPair};
pub use identity_backup::{
    derive_device_link_key, device_link_aad, format_pairing_secret_from_bytes,
    generate_pairing_secret, normalize_pairing_secret, open_device_link_v2, open_identity_backup,
    seal_device_link_v2, seal_device_link_v2_deterministic, seal_identity_backup_v1_deterministic,
    seal_identity_backup_v2, seal_identity_backup_v2_deterministic, validate_identity_backup_json,
    validate_identity_key_material, IdentityBackupError, OpenedDeviceLink, OpenedIdentityBackup,
    BACKUP_DEFAULT_V1_ITERATIONS, BACKUP_FORMAT_VERSION_V1, BACKUP_FORMAT_VERSION_V2,
    BACKUP_KDF_ID_SCRYPT, BACKUP_MAX_ENCODED_UTF8_BYTES, BACKUP_MAX_V1_ITERATIONS,
    BACKUP_MIN_PASSPHRASE_CHARS, BACKUP_MIN_V1_ITERATIONS, BACKUP_NONCE_LEN, BACKUP_SALT_LEN,
    BACKUP_TAG_LEN, BACKUP_WIRE_PREFIX_V1, BACKUP_WIRE_PREFIX_V2, DEVICE_LINK_HOST,
    DEVICE_LINK_MAX_UTF8_BYTES, DEVICE_LINK_OFFER_LIFETIME_SECS, DEVICE_LINK_PAIRING_SECRET_LEN,
    DEVICE_LINK_SCHEME, DEVICE_LINK_VERSION,
};
pub use keys::{
    ed25519_derive_public_key, ed25519_sign, ed25519_verify, is_qr_timestamp_fresh, random_bytes,
    sign_packet, validate_x25519_public_key, verify_announcement_binding, verify_packet_signature,
    x25519_derive_public_key, x25519_dh, Ed25519Keypair, X25519Keypair, DEFAULT_QR_MAX_SKEW_SECS,
};
pub use peer_rotation::{
    courier_candidate_tags, courier_epoch_day, courier_recipient_tag, current_rotating_peer_id,
    open_courier_payload, open_prekey_payload, pack_recognition_tag_block, peer_recognition_key,
    peer_recognition_tag, peer_rotation_binding_message, peer_rotation_candidate_epochs,
    peer_rotation_epoch, peer_rotation_id, peer_rotation_secret, prekey_envelope_prologue,
    recognition_block_matches, seal_courier_payload, seal_prekey_payload, sign_prekey_bundle,
    unpack_recognition_tag_block, verify_prekey_bundle, COURIER_PROLOGUE,
    PREKEY_ENVELOPE_PROLOGUE_LEN, PREKEY_PROLOGUE_PREFIX,
};
pub use remote_media::{
    open_remote_media, seal_remote_media, seal_remote_media_with_key_and_nonce, RemoteMediaError,
    SealedRemoteMedia, REMOTE_MEDIA_NONCE_BYTES, REMOTE_MEDIA_OVERHEAD_BYTES,
    REMOTE_MEDIA_TAG_BYTES,
};
pub use scrypt::{scrypt_derive_key, ScryptBackupParameters, ScryptError};
pub use sealed_envelope::{
    sealed_envelope_open, sealed_envelope_seal, sealed_envelope_seal_with_nonce,
    xchacha20poly1305_open, xchacha20poly1305_seal, xchacha20poly1305_seal_with_nonce,
    SEALED_ENVELOPE_NONCE_LEN, SEALED_ENVELOPE_TAG_LEN, XCHACHA20_NONCE_LEN, XCHACHA20_TAG_LEN,
};
pub use session::{
    open_one_way_x, seal_one_way_x, NoiseSession, NoiseSessionState, MAX_HANDSHAKE_MESSAGE_SIZE,
    MAX_MESSAGES_PER_SESSION, MAX_MESSAGE_SIZE, MAX_PRIVATE_FILE_CIPHERTEXT_SIZE,
    MAX_PRIVATE_FILE_PLAINTEXT_SIZE, SESSION_TIMEOUT_MS,
};
pub use session_manager::{
    classify_decrypt_failure, normalize_noise_slot_key, should_yield_handshake_collision,
    AuthenticatedNoiseSession, DeferredNoiseCiphertext, EarlyCiphertextBuffer,
    NoiseDecryptFailureAction, NoiseDecryptionResult, NoiseExpiryReport,
    NoiseHandshakeProcessingResult, NoiseHandshakeRecoveryRequest, NoiseRestoredSession,
    NoiseSessionManager, NoiseSessionRestoreReason, EARLY_CIPHERTEXT_LIFETIME_IOS_MS,
    EARLY_CIPHERTEXT_LIFETIME_MS, EARLY_CIPHERTEXT_MAX_BYTES, EARLY_CIPHERTEXT_MAX_GLOBAL,
    EARLY_CIPHERTEXT_MAX_PER_PEER, HANDSHAKE_COLLISION_RECOVERY_DELAY_MS, HANDSHAKE_MESSAGE_1_SIZE,
    HANDSHAKE_RATE_LIMIT_RECOVERY_DELAY_MS, HANDSHAKE_RESPONDER_TIMEOUT_MS, HANDSHAKE_TIMEOUT_MS,
    INITIATOR_COMPLETION_GRACE_MS, MAX_PENDING_RESPONDER_HANDSHAKES, PREVIOUS_SESSION_LIFETIME_MS,
    QUARANTINE_ROLLBACK_COOLDOWN_MS, REPLACEMENT_RECOVERY_INTERVAL_MS,
    REPLACEMENT_RECOVERY_MAX_ATTEMPTS, SESSION_TOKEN_SIZE,
};
pub use symmetric::{sha256, NoiseSymmetricState};
pub use triband::{
    derive_uwb_short_auth_code, wifi_bulk_open_stream, wifi_bulk_receiver_auth_proof,
    wifi_bulk_seal_stream, wifi_bulk_verify_receiver_auth_proof, WiFiBulkCryptoError,
    UWB_SAS_DOMAIN, WIFI_BULK_AAD_CONTEXT, WIFI_BULK_DEFAULT_CHUNK_SIZE, WIFI_BULK_FINAL_FLAG,
    WIFI_BULK_MAX_CHUNK_CIPHERTEXT_BYTES, WIFI_BULK_NONCE_PREFIX, WIFI_BULK_RECEIVER_AUTH_CONTEXT,
    WIFI_BULK_RECEIVER_AUTH_TAG_BYTES,
};
pub use verification::{
    build_signed_verification_qr, build_verify_response, decode_verify_challenge,
    decode_verify_response, encode_verify_challenge, encode_verify_response_with_signature,
    generate_verification_nonce_b64, is_pending_verification_expired,
    match_qr_noise_key_to_session_fingerprint, qr_timestamp_skew_seconds, should_emit_mutual_toast,
    verify_authenticated_fingerprint, verify_response_signature, verify_response_signing_preimage,
    verify_scanned_qr, BeginVerificationAction, QrVerificationSessionState,
    ReceiveChallengeOutcome, ReceiveResponseOutcome, VerificationQr, VerifyChallenge,
    VerifyResponse, DEFAULT_PENDING_VERIFICATION_TIMEOUT_MS, MAX_TRACKED_VERIFICATION_ENTRIES,
    MIN_PENDING_VERIFICATION_TIMEOUT_MS, MUTUAL_VERIFICATION_TOAST_COOLDOWN_MS,
    MUTUAL_VERIFICATION_WINDOW_MS, VERIFICATION_NONCE_BYTES, VERIFICATION_QR_CONTEXT,
    VERIFICATION_QR_VERSION, VERIFICATION_RESPONSE_CONTEXT,
};
pub use vouch::{sign_vouch_attestation, verify_vouch_attestation};
