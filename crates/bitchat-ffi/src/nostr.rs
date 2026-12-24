use std::sync::Mutex;

use bitchat_nostr as nostr;
use zeroize::Zeroize;

use crate::{BitchatPacket, NoisePayloadType, RemoteMediaDescriptor};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum NostrError {
    #[error("invalid bech32 format: {reason}")]
    InvalidBech32 { reason: String },
    #[error("invalid hex string")]
    InvalidHex,
    #[error("invalid private key")]
    InvalidPrivateKey,
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid nonce length")]
    InvalidNonceLength,
    #[error("invalid plaintext length")]
    InvalidPlaintextLength,
    #[error("unsupported NIP-44 version: {version}")]
    UnsupportedNip44Version { version: u8 },
    #[error("invalid ciphertext or payload")]
    InvalidCiphertext,
    #[error("invalid MAC")]
    InvalidMac,
    #[error("invalid NIP-44 padding")]
    InvalidPadding,
    #[error("invalid UTF-8")]
    InvalidUtf8,
    #[error("invalid Nostr event: {reason}")]
    InvalidEvent { reason: String },
    #[error("invalid JSON: {reason}")]
    InvalidJson { reason: String },
    #[error("cryptographic failure")]
    CryptographicFailure,
    #[error("invalid embedded bitchat1 payload: {reason}")]
    InvalidEmbeddedPayload { reason: String },
    #[error("invalid geohash")]
    InvalidGeohash,
    #[error("invalid relay URL")]
    InvalidRelayUrl,
    #[error("proof-of-work mining failed for difficulty {difficulty}")]
    PowMiningFailed { difficulty: u32 },
}

impl From<nostr::NostrError> for NostrError {
    fn from(err: nostr::NostrError) -> Self {
        match err {
            nostr::NostrError::InvalidBech32(r) => Self::InvalidBech32 {
                reason: r.to_string(),
            },
            nostr::NostrError::InvalidHex => Self::InvalidHex,
            nostr::NostrError::InvalidPrivateKey => Self::InvalidPrivateKey,
            nostr::NostrError::InvalidPublicKey => Self::InvalidPublicKey,
            nostr::NostrError::InvalidSignature => Self::InvalidSignature,
            nostr::NostrError::InvalidNonceLength => Self::InvalidNonceLength,
            nostr::NostrError::InvalidPlaintextLength => Self::InvalidPlaintextLength,
            nostr::NostrError::UnsupportedNip44Version(version) => {
                Self::UnsupportedNip44Version { version }
            }
            nostr::NostrError::InvalidCiphertext => Self::InvalidCiphertext,
            nostr::NostrError::InvalidMac => Self::InvalidMac,
            nostr::NostrError::InvalidPadding => Self::InvalidPadding,
            nostr::NostrError::InvalidUtf8 => Self::InvalidUtf8,
            nostr::NostrError::InvalidEvent(r) => Self::InvalidEvent {
                reason: r.to_string(),
            },
            nostr::NostrError::InvalidJson(reason) => Self::InvalidJson { reason },
            nostr::NostrError::CryptographicFailure => Self::CryptographicFailure,
            nostr::NostrError::InvalidEmbeddedPayload(r) => Self::InvalidEmbeddedPayload {
                reason: r.to_string(),
            },
            nostr::NostrError::InvalidGeohash => Self::InvalidGeohash,
            nostr::NostrError::InvalidRelayUrl => Self::InvalidRelayUrl,
            nostr::NostrError::PowMiningFailed(difficulty) => Self::PowMiningFailed { difficulty },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Bech32Decoded {
    pub hrp: String,
    pub data: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct NostrKeypair {
    pub private_key_hex: String,
    pub public_key_hex: String,
}

impl std::fmt::Debug for NostrKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NostrKeypair")
            .field("private_key_hex", &"<redacted>")
            .field("public_key_hex", &self.public_key_hex)
            .finish()
    }
}

impl From<nostr::NostrKeypair> for NostrKeypair {
    fn from(kp: nostr::NostrKeypair) -> Self {
        Self {
            private_key_hex: kp.private_key_hex.clone(),
            public_key_hex: kp.public_key_hex.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NostrEvent {
    pub id: String,
    pub pubkey: String,
    pub created_at: i64,
    pub kind: u32,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: Option<String>,
}

impl From<nostr::NostrEvent> for NostrEvent {
    fn from(e: nostr::NostrEvent) -> Self {
        Self {
            id: e.id,
            pubkey: e.pubkey,
            created_at: e.created_at,
            kind: e.kind,
            tags: e.tags,
            content: e.content,
            sig: e.sig,
        }
    }
}

impl From<NostrEvent> for nostr::NostrEvent {
    fn from(e: NostrEvent) -> Self {
        Self {
            id: e.id,
            pubkey: e.pubkey,
            created_at: e.created_at,
            kind: e.kind,
            tags: e.tags,
            content: e.content,
            sig: e.sig,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum EnvelopeFormat {
    LegacyV2,
    Nip44V2,
}

impl From<nostr::EnvelopeFormat> for EnvelopeFormat {
    fn from(f: nostr::EnvelopeFormat) -> Self {
        match f {
            nostr::EnvelopeFormat::LegacyV2 => Self::LegacyV2,
            nostr::EnvelopeFormat::Nip44V2 => Self::Nip44V2,
        }
    }
}

impl From<EnvelopeFormat> for nostr::EnvelopeFormat {
    fn from(f: EnvelopeFormat) -> Self {
        match f {
            EnvelopeFormat::LegacyV2 => Self::LegacyV2,
            EnvelopeFormat::Nip44V2 => Self::Nip44V2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DecryptedPrivateMessage {
    pub content: String,
    pub sender_pubkey: String,
    pub timestamp: i64,
    pub format: EnvelopeFormat,
    pub rumor_id: String,
    pub rumor_tags: Vec<Vec<String>>,
    pub original_message_id: Option<String>,
    pub wire_mode_hint: Option<String>,
}

impl From<nostr::DecryptedPrivateMessage> for DecryptedPrivateMessage {
    fn from(m: nostr::DecryptedPrivateMessage) -> Self {
        let original_message_id = m.original_message_id();
        let wire_mode_hint = m.wire_mode_hint();
        Self {
            content: m.content,
            sender_pubkey: m.sender_pubkey,
            timestamp: m.timestamp,
            format: m.format.into(),
            rumor_id: m.rumor_id,
            rumor_tags: m.rumor_tags,
            original_message_id,
            wire_mode_hint,
        }
    }
}

impl From<DecryptedPrivateMessage> for nostr::DecryptedPrivateMessage {
    fn from(m: DecryptedPrivateMessage) -> Self {
        Self {
            content: m.content,
            sender_pubkey: m.sender_pubkey,
            timestamp: m.timestamp,
            format: m.format.into(),
            rumor_id: m.rumor_id,
            rumor_tags: m.rumor_tags,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct GeohashBounds {
    pub lat_min: f64,
    pub lat_max: f64,
    pub lon_min: f64,
    pub lon_max: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct GeohashCenter {
    pub lat: f64,
    pub lon: f64,
}

// --- Bech32 ---

#[uniffi::export]
pub fn nostr_bech32_encode(hrp: String, data: Vec<u8>) -> Result<String, NostrError> {
    nostr::bech32_encode(&hrp, &data).map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_bech32_decode(encoded: String) -> Result<Bech32Decoded, NostrError> {
    let (hrp, data) = nostr::bech32_decode(&encoded)?;
    Ok(Bech32Decoded { hrp, data })
}

#[uniffi::export]
pub fn nostr_encode_npub(pubkey_bytes: Vec<u8>) -> Result<String, NostrError> {
    nostr::encode_npub(&pubkey_bytes).map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_decode_npub(npub: String) -> Result<Vec<u8>, NostrError> {
    nostr::decode_npub(&npub)
        .map(|k| k.to_vec())
        .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_encode_nsec(privkey_bytes: Vec<u8>) -> Result<String, NostrError> {
    nostr::encode_nsec(&privkey_bytes).map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_decode_nsec(nsec: String) -> Result<Vec<u8>, NostrError> {
    nostr::decode_nsec(&nsec)
        .map(|k| k.to_vec())
        .map_err(Into::into)
}

// --- Keys & NIP-01 Events ---

#[uniffi::export]
pub fn nostr_generate_keypair() -> Result<NostrKeypair, NostrError> {
    let kp = nostr::generate_keypair()?;
    Ok(kp.into())
}

#[uniffi::export]
pub fn nostr_derive_geohash_identity(
    seed: Vec<u8>,
    geohash: String,
) -> Result<NostrKeypair, NostrError> {
    let mut seed = seed;
    let res = nostr::derive_geohash_identity(&seed, &geohash);
    seed.zeroize();
    let kp = res?;
    Ok(kp.into())
}

#[uniffi::export]
pub fn nostr_derive_bridge_identity(
    seed: Vec<u8>,
    cell: String,
) -> Result<NostrKeypair, NostrError> {
    let mut seed = seed;
    let res = nostr::derive_bridge_identity(&seed, &cell);
    seed.zeroize();
    let kp = res?;
    Ok(kp.into())
}

#[uniffi::export]
pub fn nostr_derive_public_key_hex(private_key_hex: String) -> Result<String, NostrError> {
    nostr::derive_xonly_public_key_hex(&private_key_hex).map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_is_valid_private_key_hex(private_key_hex: String) -> bool {
    nostr::is_valid_private_key_hex(&private_key_hex)
}

#[uniffi::export]
pub fn nostr_compute_event_id(event: NostrEvent) -> Result<String, NostrError> {
    let inner: nostr::NostrEvent = event.into();
    inner.compute_event_id_hex().map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_sign_event(
    event: NostrEvent,
    private_key_hex: String,
) -> Result<NostrEvent, NostrError> {
    let mut priv_bytes =
        hex::decode(&private_key_hex).map_err(|_| NostrError::InvalidPrivateKey)?;
    let inner: nostr::NostrEvent = event.into();
    let result = inner.sign(&priv_bytes).map(Into::into).map_err(Into::into);
    priv_bytes.zeroize();
    result
}

#[uniffi::export]
pub fn nostr_verify_event_signature(event: NostrEvent) -> bool {
    let inner: nostr::NostrEvent = event.into();
    inner.verify_signature()
}

#[uniffi::export]
pub fn nostr_event_to_json(event: NostrEvent) -> Result<String, NostrError> {
    let inner: nostr::NostrEvent = event.into();
    inner.to_json().map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_event_from_json(json: String) -> Result<NostrEvent, NostrError> {
    nostr::NostrEvent::from_json(&json)
        .map(Into::into)
        .map_err(Into::into)
}

// --- NIP-13 PoW ---

#[uniffi::export]
pub fn nostr_pow_calculate_difficulty(event_id_hex: String) -> u32 {
    nostr::pow_calculate_difficulty(&event_id_hex)
}

#[uniffi::export]
pub fn nostr_pow_validate_difficulty(event: NostrEvent, minimum_difficulty: u32) -> bool {
    let inner: nostr::NostrEvent = event.into();
    nostr::pow_validate_difficulty(&inner, minimum_difficulty)
}

#[uniffi::export]
pub fn nostr_pow_mine_event(
    event: NostrEvent,
    target_difficulty: u32,
    start_nonce: u64,
    max_iterations: u64,
) -> Result<Option<NostrEvent>, NostrError> {
    let inner: nostr::NostrEvent = event.into();
    nostr::pow_mine_event(&inner, target_difficulty, start_nonce, max_iterations)
        .map(|opt| opt.map(Into::into))
        .map_err(Into::into)
}

// --- NIP-44 v2 & NIP-17 / Legacy v2 Private Messaging ---

#[uniffi::export]
pub fn nostr_nip44_conversation_key(
    private_key: Vec<u8>,
    peer_xonly_pubkey: Vec<u8>,
) -> Result<Vec<u8>, NostrError> {
    nostr::nip44_conversation_key(&private_key, &peer_xonly_pubkey)
        .map(|k| k.to_vec())
        .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_nip44_encrypt(
    plaintext: String,
    conversation_key: Vec<u8>,
) -> Result<String, NostrError> {
    let mut key: [u8; 32] = conversation_key
        .try_into()
        .map_err(|_| NostrError::InvalidPrivateKey)?;
    let result = nostr::nip44_encrypt(&plaintext, &key).map_err(Into::into);
    key.zeroize();
    result
}

#[uniffi::export]
pub fn nostr_nip44_encrypt_with_nonce(
    plaintext: String,
    conversation_key: Vec<u8>,
    nonce: Vec<u8>,
) -> Result<String, NostrError> {
    let mut key: [u8; 32] = conversation_key
        .try_into()
        .map_err(|_| NostrError::InvalidPrivateKey)?;
    let n: [u8; 32] = nonce
        .try_into()
        .map_err(|_| NostrError::InvalidNonceLength)?;
    let result = nostr::nip44_encrypt_with_nonce(&plaintext, &key, &n).map_err(Into::into);
    key.zeroize();
    result
}

#[uniffi::export]
pub fn nostr_nip44_decrypt(
    payload: String,
    conversation_key: Vec<u8>,
) -> Result<String, NostrError> {
    let mut key: [u8; 32] = conversation_key
        .try_into()
        .map_err(|_| NostrError::InvalidPrivateKey)?;
    let result = nostr::nip44_decrypt(&payload, &key).map_err(Into::into);
    key.zeroize();
    result
}

#[uniffi::export]
pub fn nostr_encrypt_legacy_v2(
    plaintext: String,
    sender_private_key: Vec<u8>,
    recipient_xonly_pubkey: Vec<u8>,
) -> Result<String, NostrError> {
    nostr::encrypt_legacy_v2(&plaintext, &sender_private_key, &recipient_xonly_pubkey)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_decrypt_legacy_v2(
    ciphertext: String,
    recipient_private_key: Vec<u8>,
    sender_xonly_pubkey: Vec<u8>,
) -> Result<String, NostrError> {
    nostr::decrypt_legacy_v2(&ciphertext, &recipient_private_key, &sender_xonly_pubkey)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_create_private_message(
    content: String,
    recipient_pubkey_hex: String,
    sender_private_key_hex: String,
    format: EnvelopeFormat,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    nostr::create_private_message(
        &content,
        &recipient_pubkey_hex,
        &sender_private_key_hex,
        format.into(),
        now_unix_secs,
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_create_nip17_self_copy(
    content: String,
    peer_recipient_pubkey_hex: String,
    sender_private_key_hex: String,
    original_message_id: Option<String>,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    nostr::create_nip17_self_copy(
        &content,
        &peer_recipient_pubkey_hex,
        &sender_private_key_hex,
        original_message_id.as_deref(),
        now_unix_secs,
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_is_gift_wrap_addressed_to(
    gift_wrap: NostrEvent,
    recipient_pubkey_hex: String,
) -> bool {
    let inner: nostr::NostrEvent = gift_wrap.into();
    nostr::is_gift_wrap_addressed_to(&inner, &recipient_pubkey_hex)
}

#[uniffi::export]
pub fn nostr_decrypt_private_message(
    gift_wrap: NostrEvent,
    recipient_private_key_hex: String,
) -> Result<DecryptedPrivateMessage, NostrError> {
    let inner: nostr::NostrEvent = gift_wrap.into();
    nostr::decrypt_private_message(&inner, &recipient_private_key_hex)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_create_dm_relay_list_event(
    relay_urls: Vec<String>,
    sender_private_key_hex: String,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    nostr::create_dm_relay_list_event(&relay_urls, &sender_private_key_hex, now_unix_secs)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_parse_dm_relay_list(event: NostrEvent) -> Vec<String> {
    let inner: nostr::NostrEvent = event.into();
    nostr::parse_dm_relay_list(&inner)
}

#[uniffi::export]
pub fn nostr_create_ephemeral_geohash_event(
    content: String,
    geohash: String,
    sender_private_key_hex: String,
    nickname: Option<String>,
    teleported: bool,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    nostr::create_ephemeral_geohash_event(
        &content,
        &geohash,
        &sender_private_key_hex,
        nickname.as_deref(),
        teleported,
        now_unix_secs,
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_create_geohash_presence_event(
    geohash: String,
    sender_private_key_hex: String,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    nostr::create_geohash_presence_event(&geohash, &sender_private_key_hex, now_unix_secs)
        .map(Into::into)
        .map_err(Into::into)
}

// --- Embedded bitchat1: Envelopes ---

#[uniffi::export]
pub fn nostr_encode_pm_embedded(
    content: String,
    message_id: String,
    recipient_peer_id_hex: String,
    sender_peer_id_hex: String,
    timestamp_millis: u64,
    allow_extended_content: bool,
) -> Result<String, NostrError> {
    nostr::encode_pm_for_nostr(
        &content,
        &message_id,
        &recipient_peer_id_hex,
        &sender_peer_id_hex,
        timestamp_millis,
        allow_extended_content,
    )
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_encode_pm_embedded_no_recipient(
    content: String,
    message_id: String,
    timestamp_millis: u64,
    allow_extended_content: bool,
) -> Result<String, NostrError> {
    nostr::encode_pm_for_nostr_no_recipient(
        &content,
        &message_id,
        timestamp_millis,
        allow_extended_content,
    )
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_encode_ack_embedded(
    ack_type: NoisePayloadType,
    message_id: String,
    recipient_peer_id_hex: String,
    sender_peer_id_hex: String,
    timestamp_millis: u64,
) -> Result<String, NostrError> {
    nostr::encode_ack_for_nostr(
        ack_type.into(),
        &message_id,
        &recipient_peer_id_hex,
        &sender_peer_id_hex,
        timestamp_millis,
    )
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_encode_ack_embedded_no_recipient(
    ack_type: NoisePayloadType,
    message_id: String,
    timestamp_millis: u64,
) -> Result<String, NostrError> {
    nostr::encode_ack_for_nostr_no_recipient(ack_type.into(), &message_id, timestamp_millis)
        .map_err(Into::into)
}

// --- Friend Invite Cross-Key Binding, Favorite Control & Remote HTTPS Validation ---

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FavoriteControlMessage {
    pub is_favorite: bool,
    pub npub: Option<String>,
    pub noise_public_key: Option<Vec<u8>>,
    pub signing_public_key: Option<Vec<u8>>,
    pub binding_signature: Option<Vec<u8>>,
    pub ed25519_binding_signature: Option<Vec<u8>>,
    pub raw_npub_token: Option<String>,
    pub is_route_refresh: bool,
}

impl From<nostr::FavoriteControlMessage> for FavoriteControlMessage {
    fn from(m: nostr::FavoriteControlMessage) -> Self {
        Self {
            is_favorite: m.is_favorite,
            npub: m.npub,
            noise_public_key: m.noise_public_key.map(|k| k.to_vec()),
            signing_public_key: m.signing_public_key.map(|k| k.to_vec()),
            binding_signature: m.binding_signature.map(|s| s.to_vec()),
            ed25519_binding_signature: m.ed25519_binding_signature.map(|s| s.to_vec()),
            raw_npub_token: m.raw_npub_token,
            is_route_refresh: m.is_route_refresh,
        }
    }
}

#[uniffi::export]
pub fn nostr_encode_favorite_control(is_favorite: bool, npub: Option<String>) -> String {
    nostr::FavoriteControlMessage::encode(is_favorite, npub.as_deref())
}

#[uniffi::export]
pub fn nostr_parse_favorite_control(content: String) -> Option<FavoriteControlMessage> {
    nostr::FavoriteControlMessage::parse(&content).map(Into::into)
}

#[uniffi::export]
pub fn nostr_friend_invite_binding_digest(
    noise_public_key: Vec<u8>,
    signing_public_key: Vec<u8>,
) -> Result<Vec<u8>, NostrError> {
    let nk: [u8; 32] = noise_public_key
        .try_into()
        .map_err(|_| NostrError::InvalidPublicKey)?;
    let sk: [u8; 32] = signing_public_key
        .try_into()
        .map_err(|_| NostrError::InvalidPublicKey)?;
    Ok(nostr::friend_invite_binding_digest(&nk, &sk).to_vec())
}

#[uniffi::export]
pub fn nostr_friend_invite_ed25519_binding_digest(
    noise_public_key: Vec<u8>,
    signing_public_key: Vec<u8>,
    nostr_npub: String,
) -> Option<Vec<u8>> {
    let nk: [u8; 32] = noise_public_key.try_into().ok()?;
    let sk: [u8; 32] = signing_public_key.try_into().ok()?;
    nostr::friend_invite_ed25519_binding_digest(&nk, &sk, &nostr_npub).map(|d| d.to_vec())
}

#[uniffi::export]
pub fn nostr_friend_invite_sign_binding(
    nostr_private_key: Vec<u8>,
    noise_public_key: Vec<u8>,
    signing_public_key: Vec<u8>,
) -> Result<Vec<u8>, NostrError> {
    let mut priv_k: [u8; 32] = nostr_private_key
        .try_into()
        .map_err(|_| NostrError::InvalidPrivateKey)?;
    let nk: [u8; 32] = noise_public_key
        .try_into()
        .map_err(|_| NostrError::InvalidPublicKey)?;
    let sk: [u8; 32] = signing_public_key
        .try_into()
        .map_err(|_| NostrError::InvalidPublicKey)?;
    let result = nostr::friend_invite_sign_binding(&priv_k, &nk, &sk)
        .map(|s| s.to_vec())
        .map_err(Into::into);
    priv_k.zeroize();
    result
}

#[uniffi::export]
pub fn nostr_friend_invite_verify_binding(
    noise_public_key: Vec<u8>,
    signing_public_key: Vec<u8>,
    nostr_npub: String,
    signature: Vec<u8>,
) -> bool {
    let (Ok(nk), Ok(sk), Ok(sig)) = (
        noise_public_key.try_into(),
        signing_public_key.try_into(),
        signature.try_into(),
    ) else {
        return false;
    };
    nostr::friend_invite_verify_binding(&nk, &sk, &nostr_npub, &sig)
}

#[uniffi::export]
pub fn nostr_friend_invite_verify_ed25519_binding(
    noise_public_key: Vec<u8>,
    signing_public_key: Vec<u8>,
    nostr_npub: String,
    signature: Vec<u8>,
) -> bool {
    let (Ok(nk), Ok(sk), Ok(sig)) = (
        noise_public_key.try_into(),
        signing_public_key.try_into(),
        signature.try_into(),
    ) else {
        return false;
    };
    nostr::friend_invite_verify_ed25519_binding(&nk, &sk, &nostr_npub, &sig)
}

#[uniffi::export]
pub fn nostr_validate_remote_https_url(raw_url: String) -> Option<String> {
    nostr::validate_remote_https_url(&raw_url)
}

#[uniffi::export]
pub fn nostr_validate_remote_https_url_with_options(
    raw_url: String,
    allow_onion: bool,
) -> Option<String> {
    nostr::validate_remote_https_url_with_options(&raw_url, allow_onion)
}

#[uniffi::export]
pub fn nostr_parse_remote_media_strict_https(content: String) -> Option<RemoteMediaDescriptor> {
    nostr::parse_remote_media_strict_https(&content).map(Into::into)
}

#[uniffi::export]
pub fn nostr_decode_embedded_bitchat(embedded: String) -> Result<BitchatPacket, NostrError> {
    nostr::decode_embedded_bitchat(&embedded)
        .map(Into::into)
        .map_err(Into::into)
}

// --- Geohash & Relays ---

#[uniffi::export]
pub fn geohash_is_valid(geohash: String) -> bool {
    nostr::is_valid_geohash(&geohash)
}

#[uniffi::export]
pub fn geohash_encode(latitude: f64, longitude: f64, precision: u32) -> String {
    nostr::geohash_encode(latitude, longitude, precision as usize)
}

#[uniffi::export]
pub fn geohash_decode_bounds(geohash: String) -> GeohashBounds {
    let b = nostr::geohash_decode_bounds(&geohash);
    GeohashBounds {
        lat_min: b.lat_min,
        lat_max: b.lat_max,
        lon_min: b.lon_min,
        lon_max: b.lon_max,
    }
}

#[uniffi::export]
pub fn geohash_decode_center(geohash: String) -> GeohashCenter {
    let c = nostr::geohash_decode_center(&geohash);
    GeohashCenter {
        lat: c.lat,
        lon: c.lon,
    }
}

#[uniffi::export]
pub fn geohash_neighbors(geohash: String) -> Vec<String> {
    nostr::geohash_neighbors(&geohash)
}

#[uniffi::export]
pub fn nostr_default_dm_relays() -> Vec<String> {
    nostr::default_dm_relays()
}

#[uniffi::export]
pub fn nostr_normalize_relay_url(raw: String, default_scheme: Option<String>) -> Option<String> {
    nostr::normalize_relay_url(&raw, default_scheme.as_deref())
}

// --- Relay Directory, Reconnect Backoff, DM Timestamp Policy, DM Relay Digest, Verified Filter ---

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct GeoRelayEntry {
    pub url: String,
    pub latitude: f64,
    pub longitude: f64,
}

impl From<nostr::GeoRelayEntry> for GeoRelayEntry {
    fn from(e: nostr::GeoRelayEntry) -> Self {
        Self {
            url: e.url,
            latitude: e.latitude,
            longitude: e.longitude,
        }
    }
}

impl From<GeoRelayEntry> for nostr::GeoRelayEntry {
    fn from(e: GeoRelayEntry) -> Self {
        Self {
            url: e.url,
            latitude: e.latitude,
            longitude: e.longitude,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DmRelayListUpdate {
    pub event: NostrEvent,
    pub digest: String,
}

#[uniffi::export]
pub fn nostr_canonical_directory_relay_url(raw: String) -> String {
    nostr::canonical_directory_relay_url(&raw)
}

#[uniffi::export]
pub fn nostr_parse_relay_directory_csv(csv: String) -> Vec<GeoRelayEntry> {
    nostr::parse_relay_directory_csv(&csv)
        .into_iter()
        .map(Into::into)
        .collect()
}

#[uniffi::export]
pub fn nostr_select_closest_relays(
    entries: Vec<GeoRelayEntry>,
    lat: f64,
    lon: f64,
    count: u32,
) -> Vec<String> {
    let inner: Vec<nostr::GeoRelayEntry> = entries.into_iter().map(Into::into).collect();
    nostr::select_closest_relays(&inner, lat, lon, count as usize)
}

#[uniffi::export]
pub fn nostr_select_closest_relays_for_geohash(
    entries: Vec<GeoRelayEntry>,
    geohash: String,
    count: u32,
) -> Vec<String> {
    let inner: Vec<nostr::GeoRelayEntry> = entries.into_iter().map(Into::into).collect();
    nostr::select_closest_relays_for_geohash(&inner, &geohash, count as usize)
}

#[uniffi::export]
pub fn nostr_relay_reconnect_next_attempt(previous_attempts: i32) -> u32 {
    nostr::relay_reconnect_next_attempt(previous_attempts)
}

#[uniffi::export]
pub fn nostr_relay_reconnect_backoff_ms(attempt: i32) -> u64 {
    nostr::relay_reconnect_backoff_ms(attempt)
}

#[uniffi::export]
pub fn nostr_dm_gift_wrap_since_millis(now_millis: i64) -> i64 {
    nostr::dm_gift_wrap_since_millis(now_millis)
}

#[uniffi::export]
pub fn nostr_is_plausible_rumor_timestamp(ts_secs: i64, now_secs: i64) -> bool {
    nostr::is_plausible_rumor_timestamp(ts_secs, now_secs)
}

#[uniffi::export]
pub fn nostr_is_acceptable_gift_wrap_timestamp(created_at_secs: i64, now_secs: i64) -> bool {
    nostr::is_acceptable_gift_wrap_timestamp(created_at_secs, now_secs)
}

#[uniffi::export]
pub fn nostr_dm_relay_list_digest(pubkey_hex: String, normalized_relays: Vec<String>) -> String {
    nostr::dm_relay_list_digest(&pubkey_hex, &normalized_relays)
}

#[uniffi::export]
pub fn nostr_build_dm_relay_list_update(
    sender_private_key_hex: String,
    relays: Vec<String>,
    allow_publish: bool,
    last_digest: Option<String>,
    now_unix_secs: i64,
) -> Result<Option<DmRelayListUpdate>, NostrError> {
    nostr::build_dm_relay_list_update(
        &sender_private_key_hex,
        &relays,
        allow_publish,
        last_digest.as_deref(),
        now_unix_secs,
    )
    .map(|opt| {
        opt.map(|u| DmRelayListUpdate {
            event: u.event.into(),
            digest: u.digest,
        })
    })
    .map_err(Into::into)
}

#[derive(uniffi::Object)]
pub struct VerifiedEventFilter {
    inner: Mutex<nostr::VerifiedEventFilter>,
}

#[uniffi::export]
impl VerifiedEventFilter {
    #[uniffi::constructor]
    pub fn new(capacity: u32) -> Self {
        Self {
            inner: Mutex::new(nostr::VerifiedEventFilter::new(capacity as usize)),
        }
    }

    #[uniffi::constructor]
    pub fn with_defaults() -> Self {
        Self {
            inner: Mutex::new(nostr::VerifiedEventFilter::default()),
        }
    }

    pub fn admit(&self, event: NostrEvent) -> bool {
        let inner: nostr::NostrEvent = event.into();
        self.inner.lock().unwrap().admit(&inner)
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }

    pub fn size(&self) -> u32 {
        self.inner.lock().unwrap().len() as u32
    }
}

// --- Blossom BUD-01 / BUD-02 / BUD-11 ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BlossomAuthAction {
    Upload,
    Delete,
}

impl From<BlossomAuthAction> for nostr::BlossomAuthAction {
    fn from(a: BlossomAuthAction) -> Self {
        match a {
            BlossomAuthAction::Upload => Self::Upload,
            BlossomAuthAction::Delete => Self::Delete,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BlossomMediaPool {
    EncryptedBlob,
    PublicMedia,
}

impl From<BlossomMediaPool> for nostr::BlossomMediaPool {
    fn from(p: BlossomMediaPool) -> Self {
        match p {
            BlossomMediaPool::EncryptedBlob => Self::EncryptedBlob,
            BlossomMediaPool::PublicMedia => Self::PublicMedia,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BlossomUploadTargets {
    pub servers: Vec<String>,
    pub is_custom_server: bool,
}

#[uniffi::export]
pub fn blossom_default_servers() -> Vec<String> {
    nostr::default_blossom_servers()
}

#[uniffi::export]
pub fn blossom_default_public_media_servers() -> Vec<String> {
    nostr::default_public_media_blossom_servers()
}

#[uniffi::export]
pub fn blossom_resolve_upload_targets(
    custom_server_url: Option<String>,
    pool: BlossomMediaPool,
    allow_onion: bool,
) -> Result<BlossomUploadTargets, NostrError> {
    let resolved = nostr::resolve_blossom_upload_targets(
        custom_server_url.as_deref(),
        pool.into(),
        allow_onion,
    )?;
    Ok(BlossomUploadTargets {
        servers: resolved.servers,
        is_custom_server: resolved.is_custom_server,
    })
}

#[uniffi::export]
pub fn blossom_create_auth_event(
    action: BlossomAuthAction,
    sha256_hex: String,
    now_unix_secs: i64,
    expiration_unix_secs: i64,
    signer_private_key_hex: Option<String>,
) -> Result<NostrEvent, NostrError> {
    nostr::create_blossom_auth_event(
        action.into(),
        &sha256_hex,
        now_unix_secs,
        expiration_unix_secs,
        signer_private_key_hex.as_deref(),
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
pub fn blossom_build_auth_header(
    action: BlossomAuthAction,
    sha256_hex: String,
    now_unix_secs: i64,
    expiration_unix_secs: Option<i64>,
    signer_private_key_hex: Option<String>,
) -> Result<String, NostrError> {
    nostr::build_blossom_auth_header(
        action.into(),
        &sha256_hex,
        now_unix_secs,
        expiration_unix_secs,
        signer_private_key_hex.as_deref(),
    )
    .map_err(Into::into)
}

#[uniffi::export]
pub fn blossom_build_upload_auth_header(
    sha256_hex: String,
    now_unix_secs: i64,
) -> Result<String, NostrError> {
    nostr::build_blossom_upload_auth_header(&sha256_hex, now_unix_secs).map_err(Into::into)
}

#[uniffi::export]
pub fn blossom_parse_upload_response(
    body_bytes: Vec<u8>,
    expected_sha256_hex: String,
) -> Result<String, NostrError> {
    nostr::parse_blossom_upload_response(&body_bytes, &expected_sha256_hex).map_err(Into::into)
}

#[derive(Default, uniffi::Object)]
pub struct BlossomServerPool {
    inner: Mutex<nostr::BlossomServerPool>,
}

#[uniffi::export]
impl BlossomServerPool {
    #[uniffi::constructor]
    pub fn with_defaults() -> Self {
        Self::default()
    }

    #[uniffi::constructor]
    pub fn new(cooldown_secs: i64) -> Self {
        Self {
            inner: Mutex::new(nostr::BlossomServerPool::new(cooldown_secs)),
        }
    }

    pub fn is_cooled_down(&self, base_url: String, content_type: String, now_secs: i64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .is_cooled_down(&base_url, &content_type, now_secs)
    }

    pub fn ordered_candidates(
        &self,
        base_urls: Vec<String>,
        content_type: String,
        is_custom_server: bool,
        prefer_last_working: bool,
        now_secs: i64,
    ) -> Vec<String> {
        self.inner.lock().unwrap().ordered_candidates(
            &base_urls,
            &content_type,
            is_custom_server,
            prefer_last_working,
            now_secs,
        )
    }

    pub fn record_success(&self, base_url: String, content_type: String, is_custom_server: bool) {
        self.inner
            .lock()
            .unwrap()
            .record_success(&base_url, &content_type, is_custom_server);
    }

    pub fn record_failure(
        &self,
        base_url: String,
        content_type: String,
        is_custom_server: bool,
        now_secs: i64,
    ) {
        self.inner.lock().unwrap().record_failure(
            &base_url,
            &content_type,
            is_custom_server,
            now_secs,
        );
    }

    pub fn last_working_server(&self, content_type: String) -> Option<String> {
        self.inner
            .lock()
            .unwrap()
            .last_working_server(&content_type)
    }

    pub fn reset_for_panic(&self) {
        self.inner.lock().unwrap().reset_for_panic();
    }
}

// --- Place Feed Organizer & Validation ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PlaceFeedSort {
    Latest,
    Top,
}

impl From<PlaceFeedSort> for nostr::PlaceFeedSort {
    fn from(s: PlaceFeedSort) -> Self {
        match s {
            PlaceFeedSort::Latest => Self::Latest,
            PlaceFeedSort::Top => Self::Top,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PlaceFeedFilter {
    All,
    LocalOnly,
    VerifiedPow,
    Trusted,
}

impl From<PlaceFeedFilter> for nostr::PlaceFeedFilter {
    fn from(f: PlaceFeedFilter) -> Self {
        match f {
            PlaceFeedFilter::All => Self::All,
            PlaceFeedFilter::LocalOnly => Self::LocalOnly,
            PlaceFeedFilter::VerifiedPow => Self::VerifiedPow,
            PlaceFeedFilter::Trusted => Self::Trusted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlaceFeedPostSummary {
    pub id: String,
    pub pubkey: String,
    pub content: String,
    pub created_at_secs: i64,
    pub nickname: Option<String>,
    pub is_urgent: bool,
    pub pow_difficulty: u32,
    pub is_teleported: bool,
    pub reply_count: u32,
    pub reaction_count: u32,
    pub is_trusted: bool,
}

impl From<PlaceFeedPostSummary> for nostr::PlaceFeedPostSummary {
    fn from(p: PlaceFeedPostSummary) -> Self {
        Self {
            id: p.id,
            pubkey: p.pubkey,
            content: p.content,
            created_at_secs: p.created_at_secs,
            nickname: p.nickname,
            is_urgent: p.is_urgent,
            pow_difficulty: p.pow_difficulty,
            is_teleported: p.is_teleported,
            reply_count: p.reply_count,
            reaction_count: p.reaction_count,
            is_trusted: p.is_trusted,
        }
    }
}

#[uniffi::export]
pub fn place_feed_sanitize_nickname(raw: String) -> Option<String> {
    nostr::sanitize_place_feed_nickname(&raw)
}

#[uniffi::export]
pub fn place_feed_engagement_score(
    pow_difficulty: u32,
    reply_count: u32,
    reaction_count: u32,
) -> i64 {
    nostr::place_feed_engagement_score(pow_difficulty, reply_count, reaction_count)
}

#[uniffi::export]
pub fn place_feed_organize_posts(
    posts: Vec<PlaceFeedPostSummary>,
    sort: PlaceFeedSort,
    filter: PlaceFeedFilter,
    query: String,
    blocked_pubkeys: Vec<String>,
) -> Vec<String> {
    let inner: Vec<nostr::PlaceFeedPostSummary> = posts.into_iter().map(Into::into).collect();
    nostr::organize_place_feed_posts(&inner, sort.into(), filter.into(), &query, &blocked_pubkeys)
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlaceFeedThreadReference {
    pub root_event_id: String,
    pub reply_event_id: Option<String>,
    pub reply_author_pubkey: Option<String>,
}

impl From<nostr::PlaceFeedThreadReference> for PlaceFeedThreadReference {
    fn from(r: nostr::PlaceFeedThreadReference) -> Self {
        Self {
            root_event_id: r.root_event_id,
            reply_event_id: r.reply_event_id,
            reply_author_pubkey: r.reply_author_pubkey,
        }
    }
}

impl From<PlaceFeedThreadReference> for nostr::PlaceFeedThreadReference {
    fn from(r: PlaceFeedThreadReference) -> Self {
        Self {
            root_event_id: r.root_event_id,
            reply_event_id: r.reply_event_id,
            reply_author_pubkey: r.reply_author_pubkey,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlaceFeedReactionTarget {
    pub target_event_id: String,
    pub emoji: String,
}

impl From<nostr::PlaceFeedReactionTarget> for PlaceFeedReactionTarget {
    fn from(r: nostr::PlaceFeedReactionTarget) -> Self {
        Self {
            target_event_id: r.target_event_id,
            emoji: r.emoji,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PlaceFeedMediaAttachment {
    pub url: String,
    pub mime_type: String,
    pub sha256_hex: String,
    pub size_bytes: Option<u32>,
    pub dimensions: Option<String>,
}

impl From<nostr::PlaceFeedMediaAttachment> for PlaceFeedMediaAttachment {
    fn from(a: nostr::PlaceFeedMediaAttachment) -> Self {
        Self {
            url: a.url,
            mime_type: a.mime_type,
            sha256_hex: a.sha256_hex,
            size_bytes: a.size_bytes,
            dimensions: a.dimensions,
        }
    }
}

impl From<PlaceFeedMediaAttachment> for nostr::PlaceFeedMediaAttachment {
    fn from(a: PlaceFeedMediaAttachment) -> Self {
        Self {
            url: a.url,
            mime_type: a.mime_type,
            sha256_hex: a.sha256_hex,
            size_bytes: a.size_bytes,
            dimensions: a.dimensions,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ParsedPlaceFeedNote {
    pub id: String,
    pub pubkey: String,
    pub content: String,
    pub created_at_secs: i64,
    pub nickname: Option<String>,
    pub geohash: String,
    pub expires_at_secs: Option<i64>,
    pub root_event_id: Option<String>,
    pub reply_to_event_id: Option<String>,
    pub pow_difficulty: u32,
    pub is_teleported: bool,
    pub attachments: Vec<PlaceFeedMediaAttachment>,
}

impl From<nostr::ParsedPlaceFeedNote> for ParsedPlaceFeedNote {
    fn from(n: nostr::ParsedPlaceFeedNote) -> Self {
        Self {
            id: n.id,
            pubkey: n.pubkey,
            content: n.content,
            created_at_secs: n.created_at_secs,
            nickname: n.nickname,
            geohash: n.geohash,
            expires_at_secs: n.expires_at_secs,
            root_event_id: n.root_event_id,
            reply_to_event_id: n.reply_to_event_id,
            pow_difficulty: n.pow_difficulty,
            is_teleported: n.is_teleported,
            attachments: n.attachments.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ParsedPlaceFeedDeletion {
    pub deleter_pubkey: String,
    pub target_ids: Vec<String>,
    pub matched_geohash: Option<String>,
}

impl From<nostr::ParsedPlaceFeedDeletion> for ParsedPlaceFeedDeletion {
    fn from(d: nostr::ParsedPlaceFeedDeletion) -> Self {
        Self {
            deleter_pubkey: d.deleter_pubkey,
            target_ids: d.target_ids,
            matched_geohash: d.matched_geohash,
        }
    }
}

#[uniffi::export]
pub fn place_feed_is_valid_hex_identifier(value: String) -> bool {
    nostr::is_valid_hex_identifier(&value)
}

#[uniffi::export]
pub fn place_feed_normalize_pubkey_hex(raw: String) -> Option<String> {
    nostr::place_feed_normalize_pubkey_hex(&raw)
}

#[uniffi::export]
pub fn place_feed_parse_expiration_secs(raw: String) -> Option<i64> {
    nostr::parse_expiration_epoch_secs(&raw)
}

#[uniffi::export]
pub fn place_feed_validated_pow_difficulty(id_hex: String, tags: Vec<Vec<String>>) -> u32 {
    nostr::validated_pow_difficulty(&id_hex, &tags)
}

#[uniffi::export]
pub fn place_feed_parse_thread_reference(
    tags: Vec<Vec<String>>,
) -> Option<PlaceFeedThreadReference> {
    nostr::parse_thread_reference(&tags).map(Into::into)
}

#[uniffi::export]
pub fn place_feed_normalize_reaction_content(raw: String) -> Option<String> {
    nostr::normalize_reaction_content(&raw)
}

#[uniffi::export]
pub fn place_feed_parse_reaction_target(event: NostrEvent) -> Option<PlaceFeedReactionTarget> {
    let inner: nostr::NostrEvent = event.into();
    nostr::parse_reaction_target(&inner).map(Into::into)
}

#[uniffi::export]
pub fn place_feed_encode_imeta_tag(attachment: PlaceFeedMediaAttachment) -> Vec<String> {
    let inner: nostr::PlaceFeedMediaAttachment = attachment.into();
    nostr::encode_imeta_tag(&inner)
}

#[uniffi::export]
pub fn place_feed_parse_media_attachments(tags: Vec<Vec<String>>) -> Vec<PlaceFeedMediaAttachment> {
    nostr::parse_media_attachments(&tags)
        .into_iter()
        .map(Into::into)
        .collect()
}

#[uniffi::export]
pub fn place_feed_parse_text_note(
    event: NostrEvent,
    valid_geohashes: Vec<String>,
    now_secs: i64,
) -> Option<ParsedPlaceFeedNote> {
    let inner: nostr::NostrEvent = event.into();
    nostr::parse_place_feed_text_note(&inner, &valid_geohashes, now_secs).map(Into::into)
}

#[uniffi::export]
pub fn place_feed_parse_deletion(
    event: NostrEvent,
    valid_geohashes: Vec<String>,
) -> Option<ParsedPlaceFeedDeletion> {
    let inner: nostr::NostrEvent = event.into();
    nostr::parse_place_feed_deletion(&inner, &valid_geohashes).map(Into::into)
}

#[derive(uniffi::Object)]
pub struct PlaceFeedDeletionTracker {
    inner: Mutex<nostr::PlaceFeedDeletionTracker>,
}

#[uniffi::export]
impl PlaceFeedDeletionTracker {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(nostr::PlaceFeedDeletionTracker::new()),
        }
    }

    pub fn is_deleted(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().is_deleted(&event_id)
    }

    pub fn record_deleted(&self, event_id: String) {
        self.inner.lock().unwrap().record_deleted(&event_id);
    }

    pub fn record_pending_deletion(&self, target_id: String, deleter_pubkey: String) {
        self.inner
            .lock()
            .unwrap()
            .record_pending_deletion(&target_id, &deleter_pubkey);
    }

    pub fn consume_if_deleted(&self, event_id: String, author_pubkey: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .consume_if_deleted(&event_id, &author_pubkey)
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }
}

impl Default for PlaceFeedDeletionTracker {
    fn default() -> Self {
        Self::new()
    }
}

// --- Event LRU Deduplicator, Peer Interop Store, DM Relay List Resolver & Retry ---

#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct NostrDeduplicationStats {
    pub capacity: u32,
    pub current_size: u32,
    pub total_checks: u64,
    pub duplicate_count: u64,
    pub eviction_count: u64,
    pub hit_rate: f64,
}

impl From<nostr::NostrDeduplicationStats> for NostrDeduplicationStats {
    fn from(s: nostr::NostrDeduplicationStats) -> Self {
        Self {
            capacity: s.capacity as u32,
            current_size: s.current_size as u32,
            total_checks: s.total_checks,
            duplicate_count: s.duplicate_count,
            eviction_count: s.eviction_count,
            hit_rate: s.hit_rate,
        }
    }
}

#[derive(uniffi::Object)]
pub struct NostrEventDeduplicator {
    pub(crate) inner: Mutex<nostr::NostrEventDeduplicator>,
}

#[uniffi::export]
impl NostrEventDeduplicator {
    #[uniffi::constructor]
    pub fn new(max_capacity: u32) -> Self {
        Self {
            inner: Mutex::new(nostr::NostrEventDeduplicator::new(max_capacity as usize)),
        }
    }

    #[uniffi::constructor]
    pub fn with_defaults() -> Self {
        Self {
            inner: Mutex::new(nostr::NostrEventDeduplicator::default()),
        }
    }

    pub fn is_duplicate(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().is_duplicate(&event_id)
    }

    pub fn contains(&self, event_id: String) -> bool {
        self.inner.lock().unwrap().contains(&event_id)
    }

    pub fn size(&self) -> u32 {
        self.inner.lock().unwrap().len() as u32
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }

    pub fn stats(&self) -> NostrDeduplicationStats {
        self.inner.lock().unwrap().stats().into()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NostrPeerWireMode {
    BitchatLegacyV2,
    BitchatNip44V2,
    StandardNip17Plaintext,
}

impl From<NostrPeerWireMode> for nostr::NostrPeerWireMode {
    fn from(m: NostrPeerWireMode) -> Self {
        match m {
            NostrPeerWireMode::BitchatLegacyV2 => Self::BitchatLegacyV2,
            NostrPeerWireMode::BitchatNip44V2 => Self::BitchatNip44V2,
            NostrPeerWireMode::StandardNip17Plaintext => Self::StandardNip17Plaintext,
        }
    }
}

impl From<nostr::NostrPeerWireMode> for NostrPeerWireMode {
    fn from(m: nostr::NostrPeerWireMode) -> Self {
        match m {
            nostr::NostrPeerWireMode::BitchatLegacyV2 => Self::BitchatLegacyV2,
            nostr::NostrPeerWireMode::BitchatNip44V2 => Self::BitchatNip44V2,
            nostr::NostrPeerWireMode::StandardNip17Plaintext => Self::StandardNip17Plaintext,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NostrPeerModeEntry {
    pub pubkey: String,
    pub mode: NostrPeerWireMode,
}

#[derive(uniffi::Object)]
pub struct NostrPeerInteropState {
    inner: Mutex<nostr::NostrPeerInteropState>,
}

#[uniffi::export]
impl NostrPeerInteropState {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(nostr::NostrPeerInteropState::new()),
        }
    }

    pub fn record_mode(&self, mode: NostrPeerWireMode, pubkey_hex: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .record_mode(mode.into(), &pubkey_hex)
    }

    pub fn mode(&self, pubkey_hex: String) -> Option<NostrPeerWireMode> {
        self.inner.lock().unwrap().mode(&pubkey_hex).map(Into::into)
    }

    pub fn all_modes(&self) -> Vec<NostrPeerModeEntry> {
        self.inner
            .lock()
            .unwrap()
            .all_modes()
            .into_iter()
            .map(|(pubkey, mode)| NostrPeerModeEntry {
                pubkey,
                mode: mode.into(),
            })
            .collect()
    }

    pub fn record_own_outgoing_rumor(&self, rumor_id: String, now_secs: i64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .record_own_outgoing_rumor(&rumor_id, now_secs)
    }

    pub fn is_own_outgoing_rumor(&self, rumor_id: String) -> bool {
        self.inner.lock().unwrap().is_own_outgoing_rumor(&rumor_id)
    }

    pub fn record_account_dm_alias(&self, conv_key: String, pubkey_hex: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .record_account_dm_alias(&conv_key, &pubkey_hex)
    }

    pub fn account_dm_pubkey(&self, conv_key: String) -> Option<String> {
        self.inner.lock().unwrap().account_dm_pubkey(&conv_key)
    }

    pub fn record_dm_relays(&self, relays: Vec<String>, pubkey_hex: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .record_dm_relays(&relays, &pubkey_hex)
    }

    pub fn dm_relays(&self, pubkey_hex: String) -> Vec<String> {
        self.inner.lock().unwrap().dm_relays(&pubkey_hex)
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }

    pub fn encode_storage_json(&self) -> Vec<u8> {
        self.inner.lock().unwrap().encode_storage_json()
    }

    pub fn load_storage_json(&self, json_bytes: Vec<u8>, now_secs: i64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .load_storage_json(&json_bytes, now_secs)
    }
}

impl Default for NostrPeerInteropState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(uniffi::Object)]
pub struct DmRelayListRetrySchedule {
    inner: Mutex<nostr::DmRelayListRetrySchedule>,
}

#[uniffi::export]
impl DmRelayListRetrySchedule {
    #[uniffi::constructor]
    pub fn new(initial_delay_ms: u64, max_delay_ms: u64) -> Self {
        Self {
            inner: Mutex::new(nostr::DmRelayListRetrySchedule::new(
                initial_delay_ms,
                max_delay_ms,
            )),
        }
    }

    pub fn on_result(&self, accepted: bool) -> Option<u64> {
        self.inner.lock().unwrap().on_result(accepted)
    }

    pub fn reset(&self) {
        self.inner.lock().unwrap().reset();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DmRelayStartedLookup {
    pub pubkey: String,
    pub subscription_id: String,
    pub generation: u64,
}

impl From<nostr::DmRelayStartedLookup> for DmRelayStartedLookup {
    fn from(l: nostr::DmRelayStartedLookup) -> Self {
        Self {
            pubkey: l.pubkey,
            subscription_id: l.subscription_id,
            generation: l.generation,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DmRelayLookupRequestOutcome {
    Skip,
    JoinInFlight {
        pubkey: String,
        subscription_id: String,
    },
    JoinPending {
        pubkey: String,
    },
    EnqueuedPending {
        pubkey: String,
        evicted_oldest_pubkey: Option<String>,
    },
    StartNow {
        lookup: DmRelayStartedLookup,
    },
}

impl From<nostr::DmRelayLookupRequestOutcome> for DmRelayLookupRequestOutcome {
    fn from(o: nostr::DmRelayLookupRequestOutcome) -> Self {
        match o {
            nostr::DmRelayLookupRequestOutcome::Skip => Self::Skip,
            nostr::DmRelayLookupRequestOutcome::JoinInFlight {
                pubkey,
                subscription_id,
            } => Self::JoinInFlight {
                pubkey,
                subscription_id,
            },
            nostr::DmRelayLookupRequestOutcome::JoinPending { pubkey } => {
                Self::JoinPending { pubkey }
            }
            nostr::DmRelayLookupRequestOutcome::EnqueuedPending {
                pubkey,
                evicted_oldest_pubkey,
            } => Self::EnqueuedPending {
                pubkey,
                evicted_oldest_pubkey,
            },
            nostr::DmRelayLookupRequestOutcome::StartNow { lookup } => Self::StartNow {
                lookup: lookup.into(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DmRelayEventOutcome {
    Ignored,
    Resolved {
        pubkey: String,
        subscription_id: String,
        relays: Vec<String>,
        started_next: Vec<DmRelayStartedLookup>,
    },
}

impl From<nostr::DmRelayEventOutcome> for DmRelayEventOutcome {
    fn from(o: nostr::DmRelayEventOutcome) -> Self {
        match o {
            nostr::DmRelayEventOutcome::Ignored => Self::Ignored,
            nostr::DmRelayEventOutcome::Resolved {
                pubkey,
                subscription_id,
                relays,
                started_next,
            } => Self::Resolved {
                pubkey,
                subscription_id,
                relays,
                started_next: started_next.into_iter().map(Into::into).collect(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DmRelayFinishOutcome {
    pub removed: bool,
    pub started_next: Vec<DmRelayStartedLookup>,
}

impl From<nostr::DmRelayFinishOutcome> for DmRelayFinishOutcome {
    fn from(o: nostr::DmRelayFinishOutcome) -> Self {
        Self {
            removed: o.removed,
            started_next: o.started_next.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(uniffi::Object)]
pub struct DmRelayListResolverState {
    inner: Mutex<nostr::DmRelayListResolverState>,
}

#[uniffi::export]
impl DmRelayListResolverState {
    #[uniffi::constructor]
    pub fn new(query_cooldown_ms: u64) -> Self {
        Self {
            inner: Mutex::new(nostr::DmRelayListResolverState::new(query_cooldown_ms)),
        }
    }

    pub fn generation(&self) -> u64 {
        self.inner.lock().unwrap().generation()
    }

    pub fn request_lookup(&self, pubkey_hex: String, now_ms: u64) -> DmRelayLookupRequestOutcome {
        self.inner
            .lock()
            .unwrap()
            .request_lookup(&pubkey_hex, now_ms)
            .into()
    }

    pub fn on_event(
        &self,
        pubkey_hex: String,
        subscription_id: String,
        lookup_generation: u64,
        event: NostrEvent,
        now_ms: u64,
    ) -> DmRelayEventOutcome {
        let inner_ev: nostr::NostrEvent = event.into();
        self.inner
            .lock()
            .unwrap()
            .on_event(
                &pubkey_hex,
                &subscription_id,
                lookup_generation,
                &inner_ev,
                now_ms,
            )
            .into()
    }

    pub fn finish_lookup(
        &self,
        pubkey_hex: String,
        subscription_id: String,
        now_ms: u64,
    ) -> DmRelayFinishOutcome {
        self.inner
            .lock()
            .unwrap()
            .finish_lookup(&pubkey_hex, &subscription_id, now_ms)
            .into()
    }

    pub fn clear(&self) -> Vec<String> {
        self.inner.lock().unwrap().clear()
    }
}

#[uniffi::export]
pub fn nostr_missed_inbox_relays(
    resolved_relays: Vec<String>,
    already_sent_to: Vec<String>,
) -> Vec<String> {
    nostr::missed_inbox_relays(&resolved_relays, &already_sent_to)
}

// --- NIP-17 / Legacy v2: & GeoDM Pipeline Reconciliation ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TimestampRandomizationFfi {
    Backdate { max_past_secs: i64 },
    SymmetricJitter { max_jitter_secs: i64 },
}

impl From<TimestampRandomizationFfi> for nostr::TimestampRandomization {
    fn from(m: TimestampRandomizationFfi) -> Self {
        match m {
            TimestampRandomizationFfi::Backdate { max_past_secs } => {
                Self::Backdate { max_past_secs }
            }
            TimestampRandomizationFfi::SymmetricJitter { max_jitter_secs } => {
                Self::SymmetricJitter { max_jitter_secs }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PrivateMessageOptionsFfi {
    pub format: EnvelopeFormat,
    pub extra_rumor_tags: Vec<Vec<String>>,
    pub wrap_recipient_pubkey_hex: Option<String>,
    pub rumor_created_at: i64,
    pub now_unix_secs: i64,
    pub timestamp_randomization: Option<TimestampRandomizationFfi>,
    pub include_legacy_recipient_p_tag: bool,
    pub max_legacy_ciphertext_bytes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Nip17OutgoingPairFfi {
    pub rumor_id: String,
    pub to_recipient: NostrEvent,
    pub self_copy: NostrEvent,
}

#[uniffi::export]
pub fn nostr_encrypt_legacy_v2_with_limit(
    plaintext: String,
    sender_private_key: Vec<u8>,
    recipient_xonly_pubkey: Vec<u8>,
    max_ciphertext_bytes: u32,
) -> Result<String, NostrError> {
    nostr::encrypt_legacy_v2_with_limit(
        &plaintext,
        &sender_private_key,
        &recipient_xonly_pubkey,
        max_ciphertext_bytes as usize,
    )
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_decrypt_legacy_v2_with_limit(
    ciphertext: String,
    recipient_private_key: Vec<u8>,
    sender_xonly_pubkey: Vec<u8>,
    max_ciphertext_bytes: u32,
) -> Result<String, NostrError> {
    nostr::decrypt_legacy_v2_with_limit(
        &ciphertext,
        &recipient_private_key,
        &sender_xonly_pubkey,
        max_ciphertext_bytes as usize,
    )
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_create_private_message_configured(
    content: String,
    recipient_pubkey_hex: String,
    sender_private_key_hex: String,
    options: PrivateMessageOptionsFfi,
) -> Result<NostrEvent, NostrError> {
    let core_opts = nostr::PrivateMessageOptions {
        format: options.format.into(),
        extra_rumor_tags: options.extra_rumor_tags,
        wrap_recipient_pubkey_hex: options.wrap_recipient_pubkey_hex,
        rumor_created_at: options.rumor_created_at,
        now_unix_secs: options.now_unix_secs,
        timestamp_randomization: options.timestamp_randomization.map(Into::into),
        include_legacy_recipient_p_tag: options.include_legacy_recipient_p_tag,
        max_legacy_ciphertext_bytes: options.max_legacy_ciphertext_bytes as usize,
    };
    nostr::create_private_message_configured(
        &content,
        &recipient_pubkey_hex,
        &sender_private_key_hex,
        &core_opts,
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn nostr_create_nip17_private_message_with_self_copy(
    content: String,
    recipient_pubkey_hex: String,
    sender_private_key_hex: String,
    extra_rumor_tags: Vec<Vec<String>>,
    rumor_created_at: i64,
    now_unix_secs: i64,
    max_past_secs: i64,
) -> Result<Nip17OutgoingPairFfi, NostrError> {
    let pair = nostr::create_nip17_private_message_with_self_copy(
        &content,
        &recipient_pubkey_hex,
        &sender_private_key_hex,
        &extra_rumor_tags,
        rumor_created_at,
        now_unix_secs,
        max_past_secs,
    )?;
    Ok(Nip17OutgoingPairFfi {
        rumor_id: pair.rumor_id,
        to_recipient: pair.to_recipient.into(),
        self_copy: pair.self_copy.into(),
    })
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn nostr_create_bitchat_private_message(
    content: String,
    recipient_pubkey_hex: String,
    sender_private_key_hex: String,
    preferred_format: EnvelopeFormat,
    rumor_created_at: i64,
    now_unix_secs: i64,
    max_past_secs: i64,
    max_legacy_ciphertext_bytes: u32,
) -> Result<NostrEvent, NostrError> {
    nostr::create_bitchat_private_message(
        &content,
        &recipient_pubkey_hex,
        &sender_private_key_hex,
        preferred_format.into(),
        rumor_created_at,
        now_unix_secs,
        max_past_secs,
        max_legacy_ciphertext_bytes as usize,
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_decrypt_private_message_with_options(
    gift_wrap: NostrEvent,
    recipient_private_key_hex: String,
    max_legacy_ciphertext_bytes: u32,
    verify_outer_signature: bool,
) -> Result<DecryptedPrivateMessage, NostrError> {
    let inner: nostr::NostrEvent = gift_wrap.into();
    nostr::decrypt_private_message_with_options(
        &inner,
        &recipient_private_key_hex,
        max_legacy_ciphertext_bytes as usize,
        verify_outer_signature,
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_geodm_conversation_key(pubkey_hex: String, geohash: String) -> String {
    nostr::geodm_conversation_key(&pubkey_hex, &geohash)
}

#[uniffi::export]
pub fn nostr_nip17_fallback_message_id(
    sender_pubkey_hex: String,
    rumor_timestamp_secs: i64,
    content: String,
) -> String {
    nostr::nip17_fallback_message_id(&sender_pubkey_hex, rumor_timestamp_secs, &content)
}

#[uniffi::export]
pub fn nostr_encode_group_payload_embedded(
    packet_type: u8,
    payload: Vec<u8>,
    sender_peer_id_hex: String,
    recipient_pubkey_or_peer_id_hex: Option<String>,
    timestamp_millis: u64,
) -> Result<String, NostrError> {
    nostr::encode_group_payload_for_nostr(
        packet_type,
        &payload,
        &sender_peer_id_hex,
        recipient_pubkey_or_peer_id_hex.as_deref(),
        timestamp_millis,
    )
    .map_err(Into::into)
}

// ---------------------------------------------------------------------------
// Remaining Nostr Event Builders (Place Feed, Reactions, Deletions, Bridge, Courier)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GeohashTextNoteOptionsFfi {
    pub nickname: Option<String>,
    pub expires_at_secs: Option<i64>,
    pub urgent: bool,
    pub teleported: bool,
    pub reply_to: Option<PlaceFeedThreadReference>,
    pub attachments: Vec<PlaceFeedMediaAttachment>,
    pub extra_tags: Vec<Vec<String>>,
    pub pow_difficulty: u32,
    pub pow_start_nonce: Option<u64>,
    pub pow_max_iterations: Option<u64>,
}

impl From<GeohashTextNoteOptionsFfi> for nostr::GeohashTextNoteOptions {
    fn from(o: GeohashTextNoteOptionsFfi) -> Self {
        Self {
            nickname: o.nickname,
            expires_at_secs: o.expires_at_secs,
            urgent: o.urgent,
            teleported: o.teleported,
            reply_to: o.reply_to.map(Into::into),
            attachments: o.attachments.into_iter().map(Into::into).collect(),
            extra_tags: o.extra_tags,
            pow_difficulty: o.pow_difficulty,
            pow_start_nonce: o.pow_start_nonce,
            pow_max_iterations: o.pow_max_iterations,
        }
    }
}

#[uniffi::export]
pub fn nostr_pow_iteration_budget(difficulty: u32) -> u64 {
    nostr::pow_iteration_budget(difficulty)
}

#[uniffi::export]
pub fn nostr_create_geohash_text_note(
    content: String,
    geohash: String,
    sender_private_key_hex: String,
    options: GeohashTextNoteOptionsFfi,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    let core_opts: nostr::GeohashTextNoteOptions = options.into();
    nostr::create_geohash_text_note(
        &content,
        &geohash,
        &sender_private_key_hex,
        &core_opts,
        created_at_secs,
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_create_geohash_reaction_event(
    emoji: String,
    target_event_id: String,
    target_author_pubkey: Option<String>,
    geohash: String,
    sender_private_key_hex: String,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    nostr::create_geohash_reaction_event(
        &emoji,
        &target_event_id,
        target_author_pubkey.as_deref(),
        &geohash,
        &sender_private_key_hex,
        created_at_secs,
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_create_delete_event(
    event_id: String,
    sender_private_key_hex: String,
    geohash: Option<String>,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    nostr::create_delete_event(
        &event_id,
        &sender_private_key_hex,
        geohash.as_deref(),
        created_at_secs,
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn nostr_create_ephemeral_geohash_event_with_pow(
    content: String,
    geohash: String,
    sender_private_key_hex: String,
    nickname: Option<String>,
    teleported: bool,
    pow_difficulty: u32,
    pow_start_nonce: Option<u64>,
    pow_max_iterations: Option<u64>,
    now_unix_secs: i64,
) -> Result<NostrEvent, NostrError> {
    nostr::create_ephemeral_geohash_event_with_pow(
        &content,
        &geohash,
        &sender_private_key_hex,
        nickname.as_deref(),
        teleported,
        pow_difficulty,
        pow_start_nonce,
        pow_max_iterations,
        now_unix_secs,
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_create_bridge_mesh_event(
    content: String,
    cell: String,
    sender_private_key_hex: String,
    nickname: Option<String>,
    mesh_sender_id: Option<String>,
    mesh_timestamp_ms: Option<u64>,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    nostr::create_bridge_mesh_event(
        &content,
        &cell,
        &sender_private_key_hex,
        nickname.as_deref(),
        mesh_sender_id.as_deref(),
        mesh_timestamp_ms,
        created_at_secs,
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_create_bridge_presence_event(
    cell: String,
    sender_private_key_hex: String,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    nostr::create_bridge_presence_event(&cell, &sender_private_key_hex, created_at_secs)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn nostr_create_courier_drop_event(
    envelope: Vec<u8>,
    recipient_tag_hex: String,
    expires_at_secs: i64,
    sender_private_key_hex: String,
    created_at_secs: i64,
) -> Result<NostrEvent, NostrError> {
    nostr::create_courier_drop_event(
        &envelope,
        &recipient_tag_hex,
        expires_at_secs,
        &sender_private_key_hex,
        created_at_secs,
    )
    .map(Into::into)
    .map_err(Into::into)
}
