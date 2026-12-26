use std::sync::Mutex;

use bitchat_crypto as crypto;

use crate::{AnnouncementPacket, BitchatPacket, PrekeyBundle, RemoteMediaDescriptor};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CryptoError {
    #[error("invalid key length")]
    InvalidKeyLength,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid session or handshake state")]
    InvalidState,
    #[error("Noise session is not established")]
    NotEstablished,
    #[error("Noise session not found for peer")]
    SessionNotFound,
    #[error("Noise session generation changed")]
    SessionGenerationChanged,
    #[error("Noise handshake failed: {reason}")]
    HandshakeFailed { reason: String },
    #[error("AEAD decryption failed")]
    DecryptionFailed,
    #[error("invalid or truncated ciphertext")]
    InvalidCiphertext,
    #[error("replay attack detected")]
    ReplayDetected,
    #[error("cipher nonce limit exceeded")]
    NonceExceeded,
    #[error("message exceeds Noise size ceiling")]
    MessageTooLarge,
    #[error("Noise session has expired")]
    SessionExpired,
    #[error("Noise session message quota exhausted")]
    SessionExhausted,
    #[error("authenticated remote static key does not match expected peer ID")]
    PeerIdentityMismatch,
    #[error("weak or non-contributory public key")]
    WeakPublicKey,
    #[error("cryptographic failure")]
    CryptographicFailure,
}

impl From<crypto::CryptoError> for CryptoError {
    fn from(err: crypto::CryptoError) -> Self {
        match err {
            crypto::CryptoError::InvalidKeyLength => Self::InvalidKeyLength,
            crypto::CryptoError::InvalidSignature => Self::InvalidSignature,
            crypto::CryptoError::InvalidState => Self::InvalidState,
            crypto::CryptoError::NotEstablished => Self::NotEstablished,
            crypto::CryptoError::SessionNotFound => Self::SessionNotFound,
            crypto::CryptoError::SessionGenerationChanged => Self::SessionGenerationChanged,
            crypto::CryptoError::HandshakeFailed(r) => Self::HandshakeFailed {
                reason: r.to_string(),
            },
            crypto::CryptoError::DecryptionFailed => Self::DecryptionFailed,
            crypto::CryptoError::InvalidCiphertext => Self::InvalidCiphertext,
            crypto::CryptoError::ReplayDetected => Self::ReplayDetected,
            crypto::CryptoError::NonceExceeded => Self::NonceExceeded,
            crypto::CryptoError::MessageTooLarge => Self::MessageTooLarge,
            crypto::CryptoError::SessionExpired => Self::SessionExpired,
            crypto::CryptoError::SessionExhausted => Self::SessionExhausted,
            crypto::CryptoError::PeerIdentityMismatch => Self::PeerIdentityMismatch,
            crypto::CryptoError::WeakPublicKey => Self::WeakPublicKey,
            crypto::CryptoError::CryptographicFailure => Self::CryptographicFailure,
        }
    }
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct KeypairBytes {
    pub private_key: Vec<u8>,
    pub public_key: Vec<u8>,
}

impl std::fmt::Debug for KeypairBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeypairBytes")
            .field("private_key", &"<redacted>")
            .field("public_key", &self.public_key)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NoiseRole {
    Initiator,
    Responder,
}

impl From<NoiseRole> for crypto::NoiseRole {
    fn from(r: NoiseRole) -> Self {
        match r {
            NoiseRole::Initiator => Self::Initiator,
            NoiseRole::Responder => Self::Responder,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NoiseSessionState {
    Uninitialized,
    Handshaking,
    Established,
}

impl From<crypto::NoiseSessionState> for NoiseSessionState {
    fn from(s: crypto::NoiseSessionState) -> Self {
        match s {
            crypto::NoiseSessionState::Uninitialized => Self::Uninitialized,
            crypto::NoiseSessionState::Handshaking => Self::Handshaking,
            crypto::NoiseSessionState::Established => Self::Established,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OpenedOneWayMessage {
    pub plaintext: Vec<u8>,
    pub sender_static_public_key: Vec<u8>,
}

/// Thread-safe stateful BitChat Noise session exported via UniFFI (`XX` and `IK` patterns).
#[derive(uniffi::Object)]
pub struct NoiseSession {
    inner: Mutex<crypto::NoiseSession>,
}

#[uniffi::export]
impl NoiseSession {
    #[uniffi::constructor]
    pub fn new_xx(
        role: NoiseRole,
        local_static_private_key: Vec<u8>,
        expected_remote_peer_id: Option<Vec<u8>>,
        now_ms: u64,
    ) -> Result<Self, CryptoError> {
        let kp = crypto::X25519Keypair::from_private_key(&local_static_private_key)?;
        let expected = parse_optional_peer_id(expected_remote_peer_id)?;
        Ok(Self {
            inner: Mutex::new(crypto::NoiseSession::new_xx(
                role.into(),
                kp,
                expected,
                now_ms,
            )),
        })
    }

    #[uniffi::constructor]
    pub fn new_ik(
        role: NoiseRole,
        local_static_private_key: Vec<u8>,
        remote_static_public_key: Option<Vec<u8>>,
        expected_remote_peer_id: Option<Vec<u8>>,
        now_ms: u64,
    ) -> Result<Self, CryptoError> {
        let kp = crypto::X25519Keypair::from_private_key(&local_static_private_key)?;
        let remote_pub: Option<[u8; 32]> = match remote_static_public_key {
            Some(bytes) => Some(
                bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeyLength)?,
            ),
            None => None,
        };
        let expected = parse_optional_peer_id(expected_remote_peer_id)?;
        Ok(Self {
            inner: Mutex::new(crypto::NoiseSession::new_ik(
                role.into(),
                kp,
                remote_pub,
                expected,
                now_ms,
            )),
        })
    }

    pub fn state(&self) -> NoiseSessionState {
        self.inner.lock().unwrap().state().into()
    }

    pub fn is_established(&self) -> bool {
        self.inner.lock().unwrap().is_established()
    }

    pub fn remote_static_public_key(&self) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap()
            .remote_static_public_key()
            .map(|k| k.to_vec())
    }

    pub fn remote_peer_id(&self) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap()
            .remote_peer_id()
            .map(|id| id.to_vec())
    }

    pub fn handshake_hash(&self) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap()
            .handshake_hash()
            .map(|h| h.to_vec())
    }

    pub fn start_handshake(&self, now_ms: u64) -> Result<Vec<u8>, CryptoError> {
        self.inner
            .lock()
            .unwrap()
            .start_handshake(now_ms)
            .map_err(Into::into)
    }

    pub fn process_handshake_message(
        &self,
        message: Vec<u8>,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        self.inner
            .lock()
            .unwrap()
            .process_handshake_message(&message, now_ms)
            .map_err(Into::into)
    }

    pub fn encrypt(&self, plaintext: Vec<u8>, now_ms: u64) -> Result<Vec<u8>, CryptoError> {
        self.inner
            .lock()
            .unwrap()
            .encrypt(&plaintext, now_ms)
            .map_err(Into::into)
    }

    pub fn decrypt(&self, ciphertext: Vec<u8>, now_ms: u64) -> Result<Vec<u8>, CryptoError> {
        self.inner
            .lock()
            .unwrap()
            .decrypt(&ciphertext, now_ms)
            .map_err(Into::into)
    }

    pub fn needs_renegotiation(&self, now_ms: u64) -> bool {
        self.inner.lock().unwrap().needs_renegotiation(now_ms)
    }

    pub fn reset(&self, now_ms: u64) {
        self.inner.lock().unwrap().reset(now_ms);
    }
}

fn parse_optional_peer_id(id: Option<Vec<u8>>) -> Result<Option<[u8; 8]>, CryptoError> {
    match id {
        Some(bytes) => {
            let arr: [u8; 8] = bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength)?;
            Ok(Some(arr))
        }
        None => Ok(None),
    }
}

// --- Key Generation, Ed25519, Packet Signing & Binding ---

#[uniffi::export]
pub fn crypto_generate_x25519_keypair() -> Result<KeypairBytes, CryptoError> {
    let kp = crypto::X25519Keypair::generate()?;
    Ok(KeypairBytes {
        private_key: kp.private_key_bytes().to_vec(),
        public_key: kp.public_key_bytes().to_vec(),
    })
}

#[uniffi::export]
pub fn crypto_x25519_derive_public_key(private_key: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    crypto::x25519_derive_public_key(&private_key)
        .map(|k| k.to_vec())
        .map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_validate_x25519_public_key(public_key: Vec<u8>) -> bool {
    crypto::validate_x25519_public_key(&public_key)
}

#[uniffi::export]
pub fn crypto_generate_ed25519_keypair() -> Result<KeypairBytes, CryptoError> {
    let kp = crypto::Ed25519Keypair::generate()?;
    Ok(KeypairBytes {
        private_key: kp.seed_bytes().to_vec(),
        public_key: kp.public_key_bytes().to_vec(),
    })
}

#[uniffi::export]
pub fn crypto_ed25519_derive_public_key(seed: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    crypto::ed25519_derive_public_key(&seed)
        .map(|k| k.to_vec())
        .map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_ed25519_sign(seed: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, CryptoError> {
    crypto::ed25519_sign(&seed, &message)
        .map(|s| s.to_vec())
        .map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_ed25519_verify(public_key: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> bool {
    crypto::ed25519_verify(&public_key, &message, &signature)
}

#[uniffi::export]
pub fn crypto_sign_packet(
    packet: BitchatPacket,
    ed25519_seed: Vec<u8>,
) -> Result<BitchatPacket, CryptoError> {
    crypto::sign_packet(packet.into(), &ed25519_seed)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_verify_packet_signature(packet: BitchatPacket, ed25519_public_key: Vec<u8>) -> bool {
    crypto::verify_packet_signature(&packet.into(), &ed25519_public_key)
}

#[uniffi::export]
pub fn crypto_verify_announcement_binding(
    packet: BitchatPacket,
    announcement: AnnouncementPacket,
) -> bool {
    crypto::verify_announcement_binding(&packet.into(), &announcement.into())
}

#[uniffi::export]
pub fn crypto_is_qr_timestamp_fresh(
    qr_timestamp_secs: i64,
    now_secs: i64,
    max_skew_secs: i64,
) -> bool {
    crypto::is_qr_timestamp_fresh(qr_timestamp_secs, now_secs, max_skew_secs)
}

#[uniffi::export]
pub fn crypto_qr_timestamp_skew_seconds(now_secs: i64, qr_timestamp_secs: i64) -> i64 {
    crypto::qr_timestamp_skew_seconds(now_secs, qr_timestamp_secs)
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VerificationQr {
    pub v: u32,
    pub noise_key_hex: String,
    pub sign_key_hex: String,
    pub npub: Option<String>,
    pub nickname: String,
    pub ts: i64,
    pub nonce_b64: String,
    pub sig_hex: String,
}

impl From<crypto::VerificationQr> for VerificationQr {
    fn from(q: crypto::VerificationQr) -> Self {
        Self {
            v: q.v,
            noise_key_hex: q.noise_key_hex,
            sign_key_hex: q.sign_key_hex,
            npub: q.npub,
            nickname: q.nickname,
            ts: q.ts,
            nonce_b64: q.nonce_b64,
            sig_hex: q.sig_hex,
        }
    }
}

impl From<VerificationQr> for crypto::VerificationQr {
    fn from(q: VerificationQr) -> Self {
        Self {
            v: q.v,
            noise_key_hex: q.noise_key_hex,
            sign_key_hex: q.sign_key_hex,
            npub: q.npub,
            nickname: q.nickname,
            ts: q.ts,
            nonce_b64: q.nonce_b64,
            sig_hex: q.sig_hex,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VerifyChallenge {
    pub noise_key_hex: String,
    pub nonce_a: Vec<u8>,
}

impl From<crypto::VerifyChallenge> for VerifyChallenge {
    fn from(c: crypto::VerifyChallenge) -> Self {
        Self {
            noise_key_hex: c.noise_key_hex,
            nonce_a: c.nonce_a,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VerifyResponse {
    pub noise_key_hex: String,
    pub nonce_a: Vec<u8>,
    pub signature: Vec<u8>,
}

impl From<crypto::VerifyResponse> for VerifyResponse {
    fn from(r: crypto::VerifyResponse) -> Self {
        Self {
            noise_key_hex: r.noise_key_hex,
            nonce_a: r.nonce_a,
            signature: r.signature,
        }
    }
}

#[uniffi::export]
pub fn crypto_verification_qr_canonical_bytes(qr: VerificationQr) -> Vec<u8> {
    let inner: crypto::VerificationQr = qr.into();
    inner.canonical_bytes()
}

#[uniffi::export]
pub fn crypto_verification_qr_to_url(qr: VerificationQr) -> String {
    let inner: crypto::VerificationQr = qr.into();
    inner.to_url_string()
}

#[uniffi::export]
pub fn crypto_verification_qr_from_url(url_string: String) -> Option<VerificationQr> {
    crypto::VerificationQr::from_url_string(&url_string).map(Into::into)
}

#[uniffi::export]
pub fn crypto_generate_verification_nonce_b64() -> Result<String, CryptoError> {
    crypto::generate_verification_nonce_b64().map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_build_signed_verification_qr(
    noise_public_key: Vec<u8>,
    signing_seed: Vec<u8>,
    nickname: String,
    npub: Option<String>,
    now_secs: i64,
) -> Result<VerificationQr, CryptoError> {
    crypto::build_signed_verification_qr(
        &noise_public_key,
        &signing_seed,
        &nickname,
        npub.as_deref(),
        now_secs,
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_verify_scanned_qr(
    url_string: String,
    now_secs: i64,
    max_skew_secs: i64,
) -> Option<VerificationQr> {
    crypto::verify_scanned_qr(&url_string, now_secs, max_skew_secs).map(Into::into)
}

#[uniffi::export]
pub fn crypto_encode_verify_challenge(noise_key_hex: String, nonce_a: Vec<u8>) -> Vec<u8> {
    crypto::encode_verify_challenge(&noise_key_hex, &nonce_a)
}

#[uniffi::export]
pub fn crypto_decode_verify_challenge(data: Vec<u8>) -> Option<VerifyChallenge> {
    crypto::decode_verify_challenge(&data).map(Into::into)
}

#[uniffi::export]
pub fn crypto_verify_response_signing_preimage(noise_key_hex: String, nonce_a: Vec<u8>) -> Vec<u8> {
    crypto::verify_response_signing_preimage(&noise_key_hex, &nonce_a)
}

#[uniffi::export]
pub fn crypto_encode_verify_response_with_signature(
    noise_key_hex: String,
    nonce_a: Vec<u8>,
    signature: Vec<u8>,
) -> Vec<u8> {
    crypto::encode_verify_response_with_signature(&noise_key_hex, &nonce_a, &signature)
}

#[uniffi::export]
pub fn crypto_build_verify_response(
    noise_key_hex: String,
    nonce_a: Vec<u8>,
    signing_seed: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    crypto::build_verify_response(&noise_key_hex, &nonce_a, &signing_seed).map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_decode_verify_response(data: Vec<u8>) -> Option<VerifyResponse> {
    crypto::decode_verify_response(&data).map(Into::into)
}

#[uniffi::export]
pub fn crypto_verify_response_signature(
    noise_key_hex: String,
    nonce_a: Vec<u8>,
    signature: Vec<u8>,
    signer_public_key_hex: String,
) -> bool {
    crypto::verify_response_signature(&noise_key_hex, &nonce_a, &signature, &signer_public_key_hex)
}

#[uniffi::export]
pub fn crypto_verify_authenticated_fingerprint(
    expected_fingerprint: String,
    live_noise_public_key: Vec<u8>,
) -> Option<String> {
    crypto::verify_authenticated_fingerprint(&expected_fingerprint, &live_noise_public_key)
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum BeginVerificationAction {
    AlreadyPendingHandshake,
    SendChallenge {
        noise_key_hex: String,
        nonce_a: Vec<u8>,
    },
    InitiateHandshake,
}

impl From<crypto::BeginVerificationAction> for BeginVerificationAction {
    fn from(a: crypto::BeginVerificationAction) -> Self {
        match a {
            crypto::BeginVerificationAction::AlreadyPendingHandshake => {
                Self::AlreadyPendingHandshake
            }
            crypto::BeginVerificationAction::SendChallenge {
                noise_key_hex,
                nonce_a,
            } => Self::SendChallenge {
                noise_key_hex,
                nonce_a,
            },
            crypto::BeginVerificationAction::InitiateHandshake => Self::InitiateHandshake,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ReceiveChallengeOutcome {
    Ignored,
    Respond {
        noise_key_hex: String,
        nonce_a: Vec<u8>,
        notify_mutual: bool,
    },
}

impl From<crypto::ReceiveChallengeOutcome> for ReceiveChallengeOutcome {
    fn from(o: crypto::ReceiveChallengeOutcome) -> Self {
        match o {
            crypto::ReceiveChallengeOutcome::Ignored => Self::Ignored,
            crypto::ReceiveChallengeOutcome::Respond {
                noise_key_hex,
                nonce_a,
                notify_mutual,
            } => Self::Respond {
                noise_key_hex,
                nonce_a,
                notify_mutual,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ReceiveResponseOutcome {
    Ignored,
    RejectedSessionFingerprintMismatch,
    Verified {
        fingerprint: String,
        noise_key_hex: String,
        notify_mutual: bool,
    },
}

impl From<crypto::ReceiveResponseOutcome> for ReceiveResponseOutcome {
    fn from(o: crypto::ReceiveResponseOutcome) -> Self {
        match o {
            crypto::ReceiveResponseOutcome::Ignored => Self::Ignored,
            crypto::ReceiveResponseOutcome::RejectedSessionFingerprintMismatch => {
                Self::RejectedSessionFingerprintMismatch
            }
            crypto::ReceiveResponseOutcome::Verified {
                fingerprint,
                noise_key_hex,
                notify_mutual,
            } => Self::Verified {
                fingerprint,
                noise_key_hex,
                notify_mutual,
            },
        }
    }
}

#[derive(uniffi::Object)]
pub struct QrVerificationSession {
    inner: Mutex<crypto::QrVerificationSessionState>,
}

#[uniffi::export]
impl QrVerificationSession {
    #[uniffi::constructor]
    pub fn new(pending_timeout_ms: u64) -> Self {
        Self {
            inner: Mutex::new(crypto::QrVerificationSessionState::new(pending_timeout_ms)),
        }
    }

    pub fn prune_expired(&self, now_ms: u64) -> Vec<String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired(now_ms)
    }

    pub fn has_unsent_pending(&self, now_ms: u64) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.has_unsent_pending(now_ms)
    }

    pub fn pending_count(&self, now_ms: u64) -> u64 {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_count(now_ms) as u64
    }

    pub fn on_peer_disconnected(&self, peer_id: String) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.on_peer_disconnected(&peer_id);
    }

    pub fn on_handshake_required(&self, peer_id: String, now_ms: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.on_handshake_required(&peer_id, now_ms);
    }

    pub fn begin_verification(
        &self,
        peer_id: String,
        qr_noise_key_hex: String,
        qr_sign_key_hex: String,
        has_established_session: bool,
        now_ms: u64,
    ) -> Result<BeginVerificationAction, CryptoError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .begin_verification(
                &peer_id,
                &qr_noise_key_hex,
                &qr_sign_key_hex,
                has_established_session,
                now_ms,
            )
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn on_peer_authenticated(&self, peer_id: String, now_ms: u64) -> Option<VerifyChallenge> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .on_peer_authenticated(&peer_id, now_ms)
            .map(Into::into)
    }

    pub fn on_receive_challenge(
        &self,
        peer_id: String,
        payload: Vec<u8>,
        my_noise_key_hex: String,
        peer_fingerprint: Option<String>,
        peer_is_already_verified: bool,
        now_ms: u64,
    ) -> ReceiveChallengeOutcome {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .on_receive_challenge(
                &peer_id,
                &payload,
                &my_noise_key_hex,
                peer_fingerprint.as_deref(),
                peer_is_already_verified,
                now_ms,
            )
            .into()
    }

    pub fn on_receive_response(
        &self,
        peer_id: String,
        payload: Vec<u8>,
        active_session_fingerprint: Option<String>,
        now_ms: u64,
    ) -> ReceiveResponseOutcome {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .on_receive_response(
                &peer_id,
                &payload,
                active_session_fingerprint.as_deref(),
                now_ms,
            )
            .into()
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }
}

#[uniffi::export]
pub fn crypto_noise_seal_one_way_x(
    sender_static_private_key: Vec<u8>,
    recipient_static_public_key: Vec<u8>,
    prologue: Vec<u8>,
    plaintext: Vec<u8>,
) -> Result<Vec<u8>, CryptoError> {
    let kp = crypto::X25519Keypair::from_private_key(&sender_static_private_key)?;
    let rec_pub: [u8; 32] = recipient_static_public_key
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    crypto::seal_one_way_x(&kp, &rec_pub, &prologue, &plaintext).map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_noise_open_one_way_x(
    recipient_static_private_key: Vec<u8>,
    prologue: Vec<u8>,
    ciphertext: Vec<u8>,
) -> Result<OpenedOneWayMessage, CryptoError> {
    let kp = crypto::X25519Keypair::from_private_key(&recipient_static_private_key)?;
    let (plaintext, sender_pub) = crypto::open_one_way_x(&kp, &prologue, &ciphertext)?;
    Ok(OpenedOneWayMessage {
        plaintext,
        sender_static_public_key: sender_pub.to_vec(),
    })
}

// --- Encrypted Remote Media (AES-256-GCM Blossom Cipher) ---

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum RemoteMediaError {
    #[error("remote media payload is empty")]
    EmptyPayload,
    #[error("remote media payload exceeds 2 MiB maximum")]
    PayloadTooLarge,
    #[error("invalid 32-byte AES-256-GCM media key")]
    InvalidKey,
    #[error("encrypted remote media could not be decrypted")]
    InvalidCiphertext,
    #[error("encrypted blob SHA-256 did not match descriptor")]
    CipherHashMismatch,
    #[error("encrypted or decrypted byte size did not match descriptor")]
    SizeMismatch,
    #[error("decrypted plaintext SHA-256 did not match descriptor")]
    PlainHashMismatch,
    #[error("system CSPRNG failure")]
    RngFailure,
}

impl From<crypto::RemoteMediaError> for RemoteMediaError {
    fn from(e: crypto::RemoteMediaError) -> Self {
        match e {
            crypto::RemoteMediaError::EmptyPayload => Self::EmptyPayload,
            crypto::RemoteMediaError::PayloadTooLarge => Self::PayloadTooLarge,
            crypto::RemoteMediaError::InvalidKey => Self::InvalidKey,
            crypto::RemoteMediaError::InvalidCiphertext => Self::InvalidCiphertext,
            crypto::RemoteMediaError::CipherHashMismatch => Self::CipherHashMismatch,
            crypto::RemoteMediaError::SizeMismatch => Self::SizeMismatch,
            crypto::RemoteMediaError::PlainHashMismatch => Self::PlainHashMismatch,
            crypto::RemoteMediaError::RngFailure => Self::RngFailure,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SealedRemoteMedia {
    pub blob: Vec<u8>,
    pub cipher_sha256: String,
    pub key: String,
    pub plain_sha256: String,
    pub size_bytes: u32,
}

impl From<crypto::SealedRemoteMedia> for SealedRemoteMedia {
    fn from(s: crypto::SealedRemoteMedia) -> Self {
        Self {
            blob: s.blob,
            cipher_sha256: s.cipher_sha256,
            key: s.key,
            plain_sha256: s.plain_sha256,
            size_bytes: s.size_bytes,
        }
    }
}

#[uniffi::export]
pub fn crypto_seal_remote_media(plaintext: Vec<u8>) -> Result<SealedRemoteMedia, RemoteMediaError> {
    crypto::seal_remote_media(&plaintext)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_open_remote_media(
    blob: Vec<u8>,
    descriptor: RemoteMediaDescriptor,
) -> Result<Vec<u8>, RemoteMediaError> {
    let inner: bitchat_wire::RemoteMediaDescriptor = descriptor.into();
    crypto::open_remote_media(&blob, &inner).map_err(Into::into)
}

// --- Courier Tags, PrekeyBundle Verification & PeerIDRotation ---

#[uniffi::export]
pub fn crypto_courier_epoch_day(unix_seconds: u64) -> u32 {
    crypto::courier_epoch_day(unix_seconds)
}

#[uniffi::export]
pub fn crypto_courier_recipient_tag(noise_static_key: Vec<u8>, epoch_day: u32) -> Vec<u8> {
    crypto::courier_recipient_tag(&noise_static_key, epoch_day).to_vec()
}

#[uniffi::export]
pub fn crypto_courier_candidate_tags(noise_static_key: Vec<u8>, unix_seconds: u64) -> Vec<Vec<u8>> {
    crypto::courier_candidate_tags(&noise_static_key, unix_seconds)
        .into_iter()
        .map(|t| t.to_vec())
        .collect()
}

#[uniffi::export]
pub fn crypto_verify_prekey_bundle(bundle: PrekeyBundle, signing_public_key: Vec<u8>) -> bool {
    let Ok(inner): Result<bitchat_wire::PrekeyBundle, _> = bundle.try_into() else {
        return false;
    };
    let Ok(pk): Result<[u8; 32], _> = signing_public_key.try_into() else {
        return false;
    };
    crypto::verify_prekey_bundle(&inner, &pk)
}

#[uniffi::export]
pub fn crypto_peer_rotation_epoch(unix_seconds: u64) -> u32 {
    crypto::peer_rotation_epoch(unix_seconds)
}

#[uniffi::export]
pub fn crypto_peer_rotation_candidate_epochs(unix_seconds: u64) -> Vec<u32> {
    crypto::peer_rotation_candidate_epochs(unix_seconds)
}

#[uniffi::export]
pub fn crypto_peer_rotation_secret(noise_static_private_key: Vec<u8>) -> Vec<u8> {
    crypto::peer_rotation_secret(&noise_static_private_key).to_vec()
}

#[uniffi::export]
pub fn crypto_peer_rotation_id(rotation_secret: Vec<u8>, epoch: u32) -> Vec<u8> {
    crypto::peer_rotation_id(&rotation_secret, epoch).to_vec()
}

#[uniffi::export]
pub fn crypto_peer_recognition_key(shared_secret: Vec<u8>) -> Vec<u8> {
    crypto::peer_recognition_key(&shared_secret).to_vec()
}

#[uniffi::export]
pub fn crypto_peer_recognition_tag(
    recognition_key: Vec<u8>,
    epoch: u32,
    sender_static_public_key: Vec<u8>,
    recipient_static_public_key: Vec<u8>,
    peer_id: Vec<u8>,
) -> Vec<u8> {
    crypto::peer_recognition_tag(
        &recognition_key,
        epoch,
        &sender_static_public_key,
        &recipient_static_public_key,
        &peer_id,
    )
    .to_vec()
}

#[uniffi::export]
pub fn crypto_pack_recognition_tag_block(tags: Vec<Vec<u8>>) -> Result<Vec<u8>, CryptoError> {
    let mut fixed = Vec::with_capacity(tags.len());
    for t in tags {
        let arr: [u8; 8] = t.try_into().map_err(|_| CryptoError::InvalidKeyLength)?;
        fixed.push(arr);
    }
    crypto::pack_recognition_tag_block(&fixed)
        .map(|b| b.to_vec())
        .map_err(Into::into)
}

#[uniffi::export]
pub fn crypto_recognition_block_matches(
    block: Vec<u8>,
    recognition_key: Vec<u8>,
    sender_static_public_key: Vec<u8>,
    recipient_static_public_key: Vec<u8>,
    peer_id: Vec<u8>,
    unix_seconds: u64,
) -> bool {
    crypto::recognition_block_matches(
        &block,
        &recognition_key,
        &sender_static_public_key,
        &recipient_static_public_key,
        &peer_id,
        unix_seconds,
    )
}

#[uniffi::export]
pub fn crypto_peer_rotation_binding_message(
    epoch: u32,
    peer_id: Vec<u8>,
    noise_static_public_key: Vec<u8>,
) -> Vec<u8> {
    crypto::peer_rotation_binding_message(epoch, &peer_id, &noise_static_public_key)
}

// --- Legacy Password-Protected Channel Encryption (PBKDF2-HMAC-SHA256 + AES-256-GCM) ---

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ChannelEncryptionError {
    #[error("no encryption key available for channel")]
    MissingChannelKey,
    #[error("password must not be empty")]
    EmptyPassword,
    #[error("encrypted channel payload is too short")]
    CiphertextTooShort,
    #[error("channel message encryption failed")]
    EncryptionFailed,
    #[error("channel message decryption or authentication failed")]
    DecryptionFailed,
    #[error("decrypted channel message is not valid UTF-8")]
    InvalidUtf8,
    #[error("system CSPRNG failure")]
    RngFailure,
}

impl From<crypto::ChannelEncryptionError> for ChannelEncryptionError {
    fn from(e: crypto::ChannelEncryptionError) -> Self {
        match e {
            crypto::ChannelEncryptionError::MissingChannelKey => Self::MissingChannelKey,
            crypto::ChannelEncryptionError::EmptyPassword => Self::EmptyPassword,
            crypto::ChannelEncryptionError::CiphertextTooShort => Self::CiphertextTooShort,
            crypto::ChannelEncryptionError::EncryptionFailed => Self::EncryptionFailed,
            crypto::ChannelEncryptionError::DecryptionFailed => Self::DecryptionFailed,
            crypto::ChannelEncryptionError::InvalidUtf8 => Self::InvalidUtf8,
            crypto::ChannelEncryptionError::RngFailure => Self::RngFailure,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ChannelKeyPacket {
    pub channel: String,
    pub password: String,
    pub timestamp_ms: Option<i64>,
}

impl From<crypto::ChannelKeyPacket> for ChannelKeyPacket {
    fn from(p: crypto::ChannelKeyPacket) -> Self {
        Self {
            channel: p.channel,
            password: p.password,
            timestamp_ms: p.timestamp_ms,
        }
    }
}

#[uniffi::export]
pub fn crypto_create_channel_key_packet(
    password: String,
    channel: String,
    timestamp_ms: i64,
) -> Vec<u8> {
    crypto::create_channel_key_packet(&password, &channel, timestamp_ms)
}

#[uniffi::export]
pub fn crypto_process_channel_key_packet(data: Vec<u8>) -> Option<ChannelKeyPacket> {
    crypto::process_channel_key_packet(&data).map(Into::into)
}

/// Thread-safe, zeroizing in-memory store for legacy password-protected channel encryption.
#[derive(uniffi::Object)]
pub struct ChannelEncryptionStore {
    inner: Mutex<crypto::ChannelEncryptionStore>,
}

#[uniffi::export]
impl ChannelEncryptionStore {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(crypto::ChannelEncryptionStore::new()),
        }
    }

    pub fn set_channel_password(&self, password: String, channel: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .set_channel_password(&password, &channel)
    }

    pub fn remove_channel_password(&self, channel: String) -> bool {
        self.inner.lock().unwrap().remove_channel_password(&channel)
    }

    pub fn has_channel_key(&self, channel: String) -> bool {
        self.inner.lock().unwrap().has_channel_key(&channel)
    }

    pub fn get_channel_password(&self, channel: String) -> Option<String> {
        self.inner.lock().unwrap().get_channel_password(&channel)
    }

    pub fn encrypt_message(
        &self,
        message: String,
        channel: String,
    ) -> Result<Vec<u8>, ChannelEncryptionError> {
        self.inner
            .lock()
            .unwrap()
            .encrypt_message(&message, &channel)
            .map_err(Into::into)
    }

    pub fn decrypt_message(
        &self,
        encrypted_data: Vec<u8>,
        channel: String,
    ) -> Result<String, ChannelEncryptionError> {
        self.inner
            .lock()
            .unwrap()
            .decrypt_message(&encrypted_data, &channel)
            .map_err(Into::into)
    }

    pub fn calculate_key_commitment(&self, channel: String) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .calculate_key_commitment(&channel)
    }

    pub fn verify_key_commitment(&self, channel: String, commitment: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .verify_key_commitment(&channel, &commitment)
    }

    pub fn active_channels(&self) -> Vec<String> {
        self.inner.lock().unwrap().active_channels()
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }
}

impl Default for ChannelEncryptionStore {
    fn default() -> Self {
        Self::new()
    }
}

// --- Multi-Peer Noise Session Manager & Early-Ciphertext Buffer ---

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AuthenticatedNoiseSession {
    pub remote_static_key: Vec<u8>,
    pub session_token: Vec<u8>,
}

impl From<crypto::AuthenticatedNoiseSession> for AuthenticatedNoiseSession {
    fn from(s: crypto::AuthenticatedNoiseSession) -> Self {
        Self {
            remote_static_key: s.remote_static_key.to_vec(),
            session_token: s.session_token.to_vec(),
        }
    }
}

impl TryFrom<AuthenticatedNoiseSession> for crypto::AuthenticatedNoiseSession {
    type Error = CryptoError;

    fn try_from(s: AuthenticatedNoiseSession) -> Result<Self, Self::Error> {
        let remote_static_key: [u8; 32] = s
            .remote_static_key
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        let session_token: [u8; 32] = s
            .session_token
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        Ok(Self {
            remote_static_key,
            session_token,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NoiseHandshakeProcessingResult {
    pub response: Option<Vec<u8>>,
    pub established_now: bool,
    pub authenticated_remote_static_key: Option<Vec<u8>>,
    pub authenticated_session_token: Option<Vec<u8>>,
}

impl From<crypto::NoiseHandshakeProcessingResult> for NoiseHandshakeProcessingResult {
    fn from(r: crypto::NoiseHandshakeProcessingResult) -> Self {
        Self {
            response: r.response,
            established_now: r.established_now,
            authenticated_remote_static_key: r.authenticated_remote_static_key.map(|k| k.to_vec()),
            authenticated_session_token: r.authenticated_session_token.map(|t| t.to_vec()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NoiseDecryptionResult {
    pub plaintext: Vec<u8>,
    pub authenticated_session: AuthenticatedNoiseSession,
    pub used_previous_session: bool,
}

impl From<crypto::NoiseDecryptionResult> for NoiseDecryptionResult {
    fn from(r: crypto::NoiseDecryptionResult) -> Self {
        Self {
            plaintext: r.plaintext,
            authenticated_session: r.authenticated_session.into(),
            used_previous_session: r.used_previous_session,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NoiseHandshakeRecoveryRequest {
    pub peer_id: String,
    pub token: u64,
}

/// An established session put back in service after a handshake that displaced it failed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NoiseRestoredSession {
    pub peer_id: String,
    pub authenticated_session: AuthenticatedNoiseSession,
    /// `true` when a recovery request for the same peer accompanies it.
    pub recovery_pending: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NoiseExpiryReport {
    pub timed_out_peers: Vec<String>,
    pub recovery_requests: Vec<NoiseHandshakeRecoveryRequest>,
    #[uniffi(default = [])]
    pub restored_sessions: Vec<NoiseRestoredSession>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NoiseDecryptFailureAction {
    DropOnly,
    DeferEarlyCiphertext,
    InitiateHandshake,
    ClearSessionAndRehandshake,
}

impl From<crypto::NoiseDecryptFailureAction> for NoiseDecryptFailureAction {
    fn from(a: crypto::NoiseDecryptFailureAction) -> Self {
        match a {
            crypto::NoiseDecryptFailureAction::DropOnly => Self::DropOnly,
            crypto::NoiseDecryptFailureAction::DeferEarlyCiphertext => Self::DeferEarlyCiphertext,
            crypto::NoiseDecryptFailureAction::InitiateHandshake => Self::InitiateHandshake,
            crypto::NoiseDecryptFailureAction::ClearSessionAndRehandshake => {
                Self::ClearSessionAndRehandshake
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeferredNoiseCiphertext {
    pub packet_timestamp_ms: u64,
    pub payload: Vec<u8>,
    pub received_at_ms: u64,
}

#[uniffi::export]
pub fn crypto_classify_noise_decrypt_failure(
    error_kind: String,
    awaiting_responder_completion: bool,
    is_deferred_retry: bool,
    has_any_session: bool,
) -> NoiseDecryptFailureAction {
    let err = match error_kind.as_str() {
        "NotEstablished" => crypto::CryptoError::NotEstablished,
        "SessionNotFound" => crypto::CryptoError::SessionNotFound,
        "SessionGenerationChanged" => crypto::CryptoError::SessionGenerationChanged,
        "DecryptionFailed" => crypto::CryptoError::DecryptionFailed,
        "InvalidCiphertext" => crypto::CryptoError::InvalidCiphertext,
        "ReplayDetected" => crypto::CryptoError::ReplayDetected,
        "MessageTooLarge" => crypto::CryptoError::MessageTooLarge,
        "SessionExpired" => crypto::CryptoError::SessionExpired,
        "SessionExhausted" => crypto::CryptoError::SessionExhausted,
        "NonceExceeded" => crypto::CryptoError::NonceExceeded,
        "PeerIdentityMismatch" => crypto::CryptoError::PeerIdentityMismatch,
        "WeakPublicKey" => crypto::CryptoError::WeakPublicKey,
        "InvalidState" => crypto::CryptoError::InvalidState,
        "CryptographicFailure" => crypto::CryptoError::CryptographicFailure,
        "InvalidKeyLength" => crypto::CryptoError::InvalidKeyLength,
        "InvalidSignature" => crypto::CryptoError::InvalidSignature,
        "HandshakeFailed" => crypto::CryptoError::HandshakeFailed(""),
        _ => crypto::CryptoError::DecryptionFailed,
    };
    crypto::classify_decrypt_failure(
        &err,
        awaiting_responder_completion,
        is_deferred_retry,
        has_any_session,
    )
    .into()
}

#[derive(uniffi::Object)]
pub struct NoiseSessionManager {
    inner: Mutex<crypto::NoiseSessionManager>,
}

#[uniffi::export]
impl NoiseSessionManager {
    #[uniffi::constructor]
    pub fn new(
        local_static_private_key: Vec<u8>,
        local_peer_id: String,
    ) -> Result<Self, CryptoError> {
        let kp = crypto::X25519Keypair::from_private_key(&local_static_private_key)?;
        Ok(Self {
            inner: Mutex::new(crypto::NoiseSessionManager::new(kp, local_peer_id)),
        })
    }

    pub fn initiate_handshake(
        &self,
        peer_id: String,
        replace_established: bool,
        retry_on_timeout: bool,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .initiate_handshake(&peer_id, replace_established, retry_on_timeout, now_ms)
            .map_err(Into::into)
    }

    pub fn initiate_reconnect_handshake(
        &self,
        peer_id: String,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .initiate_reconnect_handshake(&peer_id, now_ms)
            .map_err(Into::into)
    }

    pub fn abandon_reconnect_handshake(&self, peer_id: String, message1: Vec<u8>) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.abandon_reconnect_handshake(&peer_id, &message1)
    }

    pub fn prepare_handshake_recovery(
        &self,
        peer_id: String,
        token: u64,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.prepare_handshake_recovery(&peer_id, token, now_ms)
    }

    pub fn cancel_handshake_recovery(&self, peer_id: String, token: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.cancel_handshake_recovery(&peer_id, token);
    }

    pub fn process_handshake_message(
        &self,
        peer_id: String,
        message: Vec<u8>,
        now_ms: u64,
    ) -> Result<NoiseHandshakeProcessingResult, CryptoError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .process_handshake_message(&peer_id, &message, now_ms)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn expire_stale_handshakes(&self, now_ms: u64) -> NoiseExpiryReport {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let report = guard.expire_stale_handshakes(now_ms);
        NoiseExpiryReport {
            timed_out_peers: report.timed_out_peers,
            recovery_requests: report
                .recovery_requests
                .into_iter()
                .map(|r| NoiseHandshakeRecoveryRequest {
                    peer_id: r.peer_id,
                    token: r.token,
                })
                .collect(),
            restored_sessions: report
                .restored_sessions
                .into_iter()
                .map(|r| NoiseRestoredSession {
                    peer_id: r.peer_id,
                    authenticated_session: r.authenticated_session.into(),
                    recovery_pending: r.reason
                        == crypto::NoiseSessionRestoreReason::PendingConvergence,
                })
                .collect(),
        }
    }

    pub fn encrypt(
        &self,
        peer_id: String,
        plaintext: Vec<u8>,
        now_ms: u64,
    ) -> Result<Vec<u8>, CryptoError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .encrypt(&peer_id, &plaintext, now_ms)
            .map_err(Into::into)
    }

    pub fn encrypt_for_session(
        &self,
        peer_id: String,
        plaintext: Vec<u8>,
        expected_session: AuthenticatedNoiseSession,
        now_ms: u64,
    ) -> Result<Vec<u8>, CryptoError> {
        let expected: crypto::AuthenticatedNoiseSession = expected_session.try_into()?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .encrypt_for_session(&peer_id, &plaintext, &expected, now_ms)
            .map_err(Into::into)
    }

    pub fn decrypt_with_session(
        &self,
        peer_id: String,
        ciphertext: Vec<u8>,
        now_ms: u64,
    ) -> Result<NoiseDecryptionResult, CryptoError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .decrypt_with_session(&peer_id, &ciphertext, now_ms)
            .map(Into::into)
            .map_err(Into::into)
    }

    pub fn remove_session(&self, peer_id: String) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove_session(&peer_id);
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }

    pub fn set_ios_quarantine_mode(&self, enabled: bool) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.set_ios_quarantine_mode(enabled);
    }

    pub fn needs_sweep(&self) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.needs_sweep()
    }

    pub fn has_established_session(&self, peer_id: String) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.has_established_session(&peer_id)
    }

    pub fn has_any_session(&self, peer_id: String) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.has_any_session(&peer_id)
    }

    pub fn is_awaiting_responder_handshake_completion(&self, peer_id: String) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.is_awaiting_responder_handshake_completion(&peer_id)
    }

    pub fn session_state(&self, peer_id: String) -> NoiseSessionState {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.session_state(&peer_id).into()
    }

    pub fn authenticated_session(&self, peer_id: String) -> Option<AuthenticatedNoiseSession> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.authenticated_session(&peer_id).map(Into::into)
    }

    pub fn sessions_needing_rekey(&self, now_ms: u64) -> Vec<String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.sessions_needing_rekey(now_ms)
    }

    pub fn active_session_count(&self) -> u64 {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.active_session_count() as u64
    }

    pub fn replacement_candidate_count(&self) -> u64 {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.replacement_candidate_count() as u64
    }

    pub fn previous_session_count(&self) -> u64 {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.previous_session_count() as u64
    }
}

#[derive(uniffi::Object)]
pub struct EarlyCiphertextBuffer {
    inner: Mutex<crypto::EarlyCiphertextBuffer>,
}

#[uniffi::export]
impl EarlyCiphertextBuffer {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(crypto::EarlyCiphertextBuffer::new()),
        }
    }

    pub fn defer(
        &self,
        peer_id: String,
        packet_timestamp_ms: u64,
        payload: Vec<u8>,
        now_ms: u64,
    ) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.defer(&peer_id, packet_timestamp_ms, payload, now_ms)
    }

    pub fn drain_for_peer(&self, peer_id: String, now_ms: u64) -> Vec<DeferredNoiseCiphertext> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .drain_for_peer(&peer_id, now_ms)
            .into_iter()
            .map(|item| DeferredNoiseCiphertext {
                packet_timestamp_ms: item.packet_timestamp_ms,
                payload: item.payload,
                received_at_ms: item.received_at_ms,
            })
            .collect()
    }

    pub fn purge_expired(&self, now_ms: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.purge_expired(now_ms);
    }

    pub fn clear_peer(&self, peer_id: String) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear_peer(&peer_id);
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }

    pub fn total_count(&self) -> u64 {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.total_count() as u64
    }

    pub fn total_bytes(&self) -> u64 {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.total_bytes() as u64
    }
}

impl Default for EarlyCiphertextBuffer {
    fn default() -> Self {
        Self::new()
    }
}
