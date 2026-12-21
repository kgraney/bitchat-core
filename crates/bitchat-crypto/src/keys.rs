use bitchat_wire::{short_peer_id_bytes, AnnouncementPacket, BitchatPacket};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::error::CryptoError;

/// Default maximum allowed clock skew (seconds) for signed verification QRs (`NOISE_PEER_ID_BINDING.md`).
pub const DEFAULT_QR_MAX_SKEW_SECS: i64 = 300;

/// Fill `buf` from the OS CSPRNG.
pub fn random_bytes(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::getrandom(buf).map_err(|_| CryptoError::CryptographicFailure)
}

/// X25519 static/ephemeral keypair used by Noise Protocol handshakes.
#[derive(Clone)]
pub struct X25519Keypair {
    private_key: [u8; 32],
    public_key: [u8; 32],
}

impl Drop for X25519Keypair {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

impl X25519Keypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut raw = [0u8; 32];
        random_bytes(&mut raw)?;
        let kp = Self::from_private_key(&raw);
        raw.zeroize();
        kp
    }

    pub fn from_private_key(private_key: &[u8]) -> Result<Self, CryptoError> {
        let priv_arr: [u8; 32] = private_key
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        let secret = StaticSecret::from(priv_arr);
        let pub_key = X25519PublicKey::from(&secret);
        Ok(Self {
            private_key: priv_arr,
            public_key: pub_key.to_bytes(),
        })
    }

    pub fn private_key_bytes(&self) -> &[u8; 32] {
        &self.private_key
    }

    pub fn public_key_bytes(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// Perform X25519 Diffie-Hellman, rejecting all-zero low-order shared secrets.
    pub fn dh(&self, peer_public_key: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
        x25519_dh(&self.private_key, peer_public_key)
    }
}

/// Perform X25519 DH, rejecting non-contributory all-zero shared secrets.
pub fn x25519_dh(
    private_key: &[u8; 32],
    peer_public_key: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let secret = StaticSecret::from(*private_key);
    let peer = X25519PublicKey::from(*peer_public_key);
    let shared = secret.diffie_hellman(&peer);
    let bytes = *shared.as_bytes();
    if bool::from(bytes.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::WeakPublicKey);
    }
    Ok(bytes)
}

/// Derive the 32-byte X25519 public key from a 32-byte private key.
pub fn x25519_derive_public_key(private_key: &[u8]) -> Result<[u8; 32], CryptoError> {
    Ok(*X25519Keypair::from_private_key(private_key)?.public_key_bytes())
}

/// Ed25519 signing keypair used for mesh packet authentication (announcements, leaves, etc.).
#[derive(Clone)]
pub struct Ed25519Keypair {
    seed: [u8; 32],
    public_key: [u8; 32],
}

impl Drop for Ed25519Keypair {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl Ed25519Keypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = [0u8; 32];
        random_bytes(&mut seed)?;
        let kp = Self::from_seed(&seed);
        seed.zeroize();
        kp
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        let seed_arr: [u8; 32] = seed.try_into().map_err(|_| CryptoError::InvalidKeyLength)?;
        let signing = SigningKey::from_bytes(&seed_arr);
        Ok(Self {
            seed: seed_arr,
            public_key: signing.verifying_key().to_bytes(),
        })
    }

    pub fn seed_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public_key_bytes(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signing = SigningKey::from_bytes(&self.seed);
        signing.sign(message).to_bytes()
    }
}

/// Sign arbitrary bytes with a 32-byte Ed25519 private seed.
pub fn ed25519_sign(seed: &[u8], message: &[u8]) -> Result<[u8; 64], CryptoError> {
    Ok(Ed25519Keypair::from_seed(seed)?.sign(message))
}

/// Derive a 32-byte Ed25519 public key from a 32-byte seed.
pub fn ed25519_derive_public_key(seed: &[u8]) -> Result<[u8; 32], CryptoError> {
    Ok(*Ed25519Keypair::from_seed(seed)?.public_key_bytes())
}

/// Verify a 64-byte Ed25519 signature over `message` against a 32-byte public key.
pub fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk_arr): Result<[u8; 32], _> = public_key.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = signature.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(message, &sig).is_ok()
}

/// Sign an outer `BitchatPacket` with a 32-byte Ed25519 seed, attaching its 64-byte signature.
pub fn sign_packet(
    mut packet: BitchatPacket,
    ed25519_seed: &[u8],
) -> Result<BitchatPacket, CryptoError> {
    let preimage = packet
        .encode_for_signing()
        .map_err(|_| CryptoError::CryptographicFailure)?;
    let sig = ed25519_sign(ed25519_seed, &preimage)?;
    packet.signature = Some(sig.to_vec());
    Ok(packet)
}

/// Verify an outer `BitchatPacket`'s Ed25519 signature across all accepted preimages
/// (canonical legacy-padded + iOS 2.0/2.1 wire-padded variant when distinct).
pub fn verify_packet_signature(packet: &BitchatPacket, ed25519_public_key: &[u8]) -> bool {
    let Some(sig) = packet.signature.as_deref() else {
        return false;
    };
    let Ok(preimages) = packet.signing_preimages_for_verification() else {
        return false;
    };
    preimages
        .iter()
        .any(|preimage| ed25519_verify(ed25519_public_key, preimage, sig))
}

/// Enforce the `NOISE_PEER_ID_BINDING.md` announcement contract:
/// 1. `announcement.noise_public_key` and `announcement.signing_public_key` are 32 bytes.
/// 2. `short_peer_id_bytes(noise_public_key)` matches `packet.sender_id`.
/// 3. `packet`'s Ed25519 signature verifies under `announcement.signing_public_key`.
pub fn verify_announcement_binding(
    packet: &BitchatPacket,
    announcement: &AnnouncementPacket,
) -> bool {
    if announcement.noise_public_key.len() != 32 || announcement.signing_public_key.len() != 32 {
        return false;
    }
    let derived_id = short_peer_id_bytes(&announcement.noise_public_key);
    if packet.sender_id.as_slice() != derived_id.as_slice() {
        return false;
    }
    verify_packet_signature(packet, &announcement.signing_public_key)
}

/// Overflow-safe QR timestamp freshness check per `NOISE_PEER_ID_BINDING.md`:
/// accepts iff `|qr_timestamp_secs - now_secs| <= max_skew_secs` using `u128` difference
/// saturated to `i64::MAX` so signed subtraction overflow can never accept stale/extreme values.
pub fn is_qr_timestamp_fresh(qr_timestamp_secs: i64, now_secs: i64, max_skew_secs: i64) -> bool {
    if max_skew_secs < 0 {
        return false;
    }
    let abs_diff: u64 = qr_timestamp_secs.abs_diff(now_secs);
    let saturated: i64 = i64::try_from(abs_diff).unwrap_or(i64::MAX);
    saturated <= max_skew_secs
}
