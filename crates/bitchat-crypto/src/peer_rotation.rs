use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use bitchat_wire::{
    PrekeyBundle, ANNOUNCE_V2_TAG_BLOCK_SIZE, COURIER_TAG_SIZE, PEER_ROTATION_ID_SIZE,
    PEER_ROTATION_TAG_SLOTS,
};

use crate::error::CryptoError;
use crate::keys::ed25519_verify;

type HmacSha256 = Hmac<Sha256>;

const COURIER_TAG_CONTEXT: &[u8] = b"bitchat-courier-tag-v1";
const ROTATION_PERIOD_SECONDS: u64 = 3_600;
const ROTATION_INFO: &[u8] = b"bitchat-peer-rotation-v1";
const PEER_ID_CONTEXT: &[u8] = b"bitchat-peer-id-v2";
const RECOGNITION_INFO: &[u8] = b"bitchat-recognition-v1";
const BINDING_CONTEXT: &[u8] = b"bitchat-peerid-binding-v1";

// ---------------------------------------------------------------------------
// CourierEnvelope Rotating Recipient Tags (matches iOS CourierEnvelope.swift)
// ---------------------------------------------------------------------------

/// UTC day number used to rotate courier recipient tags.
pub const fn courier_epoch_day(unix_seconds: u64) -> u32 {
    (unix_seconds / 86_400) as u32
}

/// Rotating 16-byte courier recipient hint: `HMAC-SHA256(noise_static_key, "bitchat-courier-tag-v1" || epoch_day BE)[..16]`.
pub fn courier_recipient_tag(noise_static_key: &[u8], epoch_day: u32) -> [u8; COURIER_TAG_SIZE] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(noise_static_key)
        .expect("HMAC-SHA256 accepts any key size");
    mac.update(COURIER_TAG_CONTEXT);
    mac.update(&epoch_day.to_be_bytes());
    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; COURIER_TAG_SIZE];
    tag.copy_from_slice(&full[..COURIER_TAG_SIZE]);
    tag
}

/// Adjacent-day candidate tags `[day - 1, day, day + 1]` (clamped at 0) matching iOS `CourierEnvelope.candidateTags`.
pub fn courier_candidate_tags(
    noise_static_key: &[u8],
    unix_seconds: u64,
) -> [[u8; COURIER_TAG_SIZE]; 3] {
    let day = courier_epoch_day(unix_seconds);
    let prev = day.saturating_sub(1);
    let next = day.saturating_add(1);
    [
        courier_recipient_tag(noise_static_key, prev),
        courier_recipient_tag(noise_static_key, day),
        courier_recipient_tag(noise_static_key, next),
    ]
}

// ---------------------------------------------------------------------------
// PrekeyBundle Verification (matches iOS PrekeyBundle.swift)
// ---------------------------------------------------------------------------

/// Verifies a `PrekeyBundle`'s Ed25519 signature over `bundle.signable_bytes()`.
pub fn verify_prekey_bundle(bundle: &PrekeyBundle, signing_public_key: &[u8; 32]) -> bool {
    let msg = bundle.signable_bytes();
    ed25519_verify(signing_public_key, &msg, &bundle.signature)
}

// ---------------------------------------------------------------------------
// PeerIDRotation (matches iOS BitFoundation PeerIDRotation.swift)
// ---------------------------------------------------------------------------

/// Hourly wall-clock rotation epoch (`unix_seconds / 3600`).
pub const fn peer_rotation_epoch(unix_seconds: u64) -> u32 {
    (unix_seconds / ROTATION_PERIOD_SECONDS) as u32
}

/// Candidate epochs `[epoch - 1, epoch, epoch + 1]` (or `[0, 1]` at epoch 0).
pub fn peer_rotation_candidate_epochs(unix_seconds: u64) -> Vec<u32> {
    let current = peer_rotation_epoch(unix_seconds);
    if current == 0 {
        vec![0, 1]
    } else {
        vec![current - 1, current, current.wrapping_add(1)]
    }
}

/// Derives the 32-byte long-lived rotation secret from the device's Noise static private key
/// via `HKDF-SHA256(ikm = noise_static_private_key, salt = "", info = "bitchat-peer-rotation-v1")`.
pub fn peer_rotation_secret(noise_static_private_key: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, noise_static_private_key);
    let mut out = [0u8; 32];
    hk.expand(ROTATION_INFO, &mut out)
        .expect("32-byte HKDF-SHA256 output is always valid");
    out
}

/// Derives this device's 8-byte rotating peer ID for `epoch`:
/// `HMAC-SHA256(rotation_secret, "bitchat-peer-id-v2" || epoch BE)[..8]`.
pub fn peer_rotation_id(rotation_secret: &[u8], epoch: u32) -> [u8; PEER_ROTATION_ID_SIZE] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(rotation_secret)
        .expect("HMAC-SHA256 accepts any key size");
    mac.update(PEER_ID_CONTEXT);
    mac.update(&epoch.to_be_bytes());
    let full = mac.finalize().into_bytes();
    let mut id = [0u8; PEER_ROTATION_ID_SIZE];
    id.copy_from_slice(&full[..PEER_ROTATION_ID_SIZE]);
    id
}

/// Convenience wrapper deriving the current rotating peer ID at `unix_seconds`.
pub fn current_rotating_peer_id(
    noise_static_private_key: &[u8],
    unix_seconds: u64,
) -> [u8; PEER_ROTATION_ID_SIZE] {
    let secret = peer_rotation_secret(noise_static_private_key);
    peer_rotation_id(&secret, peer_rotation_epoch(unix_seconds))
}

/// Derives the 32-byte pairwise recognition key from two peers' X25519 shared secret:
/// `HKDF-SHA256(ikm = shared_secret, salt = "", info = "bitchat-recognition-v1")`.
pub fn peer_recognition_key(shared_secret: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, shared_secret);
    let mut out = [0u8; 32];
    hk.expand(RECOGNITION_INFO, &mut out)
        .expect("32-byte HKDF-SHA256 output is always valid");
    out
}

fn copy_fixed<const N: usize>(input: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let n = input.len().min(N);
    out[..n].copy_from_slice(&input[..n]);
    out
}

/// Directional 8-byte recognition tag bound to `(epoch, sender_pk, recipient_pk, peer_id)`.
pub fn peer_recognition_tag(
    recognition_key: &[u8],
    epoch: u32,
    sender_static_public_key: &[u8],
    recipient_static_public_key: &[u8],
    peer_id: &[u8],
) -> [u8; PEER_ROTATION_ID_SIZE] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(recognition_key)
        .expect("HMAC-SHA256 accepts any key size");
    mac.update(&epoch.to_be_bytes());
    mac.update(&copy_fixed::<32>(sender_static_public_key));
    mac.update(&copy_fixed::<32>(recipient_static_public_key));
    mac.update(&copy_fixed::<PEER_ROTATION_ID_SIZE>(peer_id));
    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; PEER_ROTATION_ID_SIZE];
    tag.copy_from_slice(&full[..PEER_ROTATION_ID_SIZE]);
    tag
}

/// Packs up to 8 recognition tags into a fixed 64-byte block, shuffling slot order and filling
/// unused slots with CSPRNG random bytes so slot count & positions leak nothing.
pub fn pack_recognition_tag_block(
    tags: &[[u8; PEER_ROTATION_ID_SIZE]],
) -> Result<[u8; ANNOUNCE_V2_TAG_BLOCK_SIZE], CryptoError> {
    let mut block = [0u8; ANNOUNCE_V2_TAG_BLOCK_SIZE];
    getrandom::getrandom(&mut block).map_err(|_| CryptoError::CryptographicFailure)?;

    for (idx, tag) in tags.iter().take(PEER_ROTATION_TAG_SLOTS).enumerate() {
        let start = idx * PEER_ROTATION_ID_SIZE;
        block[start..start + PEER_ROTATION_ID_SIZE].copy_from_slice(tag);
    }
    // Fisher-Yates over ALL slots: shuffling only the real tags would keep them in the leading
    // slots, letting an observer compare blocks across announces to estimate the tag count.
    let mut rand_buf = [0u8; PEER_ROTATION_TAG_SLOTS];
    getrandom::getrandom(&mut rand_buf).map_err(|_| CryptoError::CryptographicFailure)?;
    for i in (1..PEER_ROTATION_TAG_SLOTS).rev() {
        let j = (rand_buf[i] as usize) % (i + 1);
        for b in 0..PEER_ROTATION_ID_SIZE {
            block.swap(i * PEER_ROTATION_ID_SIZE + b, j * PEER_ROTATION_ID_SIZE + b);
        }
    }
    Ok(block)
}

/// Splits a 64-byte tag block into its 8 fixed 8-byte candidate slots.
pub fn unpack_recognition_tag_block(
    block: &[u8],
) -> Option<[[u8; PEER_ROTATION_ID_SIZE]; PEER_ROTATION_TAG_SLOTS]> {
    if block.len() != ANNOUNCE_V2_TAG_BLOCK_SIZE {
        return None;
    }
    let mut out = [[0u8; PEER_ROTATION_ID_SIZE]; PEER_ROTATION_TAG_SLOTS];
    for (i, slot) in out.iter_mut().enumerate() {
        let start = i * PEER_ROTATION_ID_SIZE;
        slot.copy_from_slice(&block[start..start + PEER_ROTATION_ID_SIZE]);
    }
    Some(out)
}

/// Constant-time full scan testing whether any slot in `block` matches `sender -> recipient`
/// for any candidate epoch around `unix_seconds`.
pub fn recognition_block_matches(
    block: &[u8],
    recognition_key: &[u8],
    sender_static_public_key: &[u8],
    recipient_static_public_key: &[u8],
    peer_id: &[u8],
    unix_seconds: u64,
) -> bool {
    let Some(slots) = unpack_recognition_tag_block(block) else {
        return false;
    };
    let epochs = peer_rotation_candidate_epochs(unix_seconds);
    let expected: Vec<[u8; PEER_ROTATION_ID_SIZE]> = epochs
        .into_iter()
        .map(|ep| {
            peer_recognition_tag(
                recognition_key,
                ep,
                sender_static_public_key,
                recipient_static_public_key,
                peer_id,
            )
        })
        .collect();

    let mut matched = subtle::Choice::from(0u8);
    for slot in &slots {
        for cand in &expected {
            matched |= slot.ct_eq(cand);
        }
    }
    bool::from(matched)
}

/// Canonical bytes signed with Ed25519 inside a completed Noise session to prove a rotating
/// `peer_id` belongs to `noise_static_public_key` for `epoch`.
pub fn peer_rotation_binding_message(
    epoch: u32,
    peer_id: &[u8],
    noise_static_public_key: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(BINDING_CONTEXT.len() + 4 + PEER_ROTATION_ID_SIZE + 32);
    out.extend_from_slice(BINDING_CONTEXT);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&copy_fixed::<PEER_ROTATION_ID_SIZE>(peer_id));
    out.extend_from_slice(&copy_fixed::<32>(noise_static_public_key));
    out
}
