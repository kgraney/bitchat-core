pub mod cipher;
pub mod error;
pub mod handshake;
pub mod keys;
pub mod session;
pub mod symmetric;

#[cfg(kani)]
mod kani_proofs;

pub use cipher::{
    NoiseCipherState, POLY1305_TAG_BYTES, REPLAY_WINDOW_SIZE, TRANSPORT_CIPHERTEXT_OVERHEAD,
    TRANSPORT_NONCE_BYTES,
};
pub use error::CryptoError;
pub use handshake::{NoiseHandshakeState, NoisePattern, NoiseRole, NoiseTransportPair};
pub use keys::{
    ed25519_derive_public_key, ed25519_sign, ed25519_verify, is_qr_timestamp_fresh, random_bytes,
    sign_packet, validate_x25519_public_key, verify_announcement_binding, verify_packet_signature,
    x25519_derive_public_key, x25519_dh, Ed25519Keypair, X25519Keypair, DEFAULT_QR_MAX_SKEW_SECS,
};
pub use session::{
    open_one_way_x, seal_one_way_x, NoiseSession, NoiseSessionState, MAX_HANDSHAKE_MESSAGE_SIZE,
    MAX_MESSAGES_PER_SESSION, MAX_MESSAGE_SIZE, MAX_PRIVATE_FILE_CIPHERTEXT_SIZE,
    MAX_PRIVATE_FILE_PLAINTEXT_SIZE, SESSION_TIMEOUT_MS,
};
pub use symmetric::NoiseSymmetricState;
