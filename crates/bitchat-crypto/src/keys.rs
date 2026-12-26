use bitchat_wire::{short_peer_id_bytes, AnnouncementPacket, BitchatPacket};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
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

/// All 15 X25519 32-byte public keys rejected upfront by BitChat (matching iOS `lowOrderPoints`):
/// the 14 RFC 7748 low-order / MSB-set Curve25519 points plus `[0xFF; 32]`.
pub const BLACKLISTED_X25519_POINTS: [[u8; 32]; 15] = [
    // 0 (order 1) and with bit 255 set
    [0x00; 32],
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x80,
    ],
    // 1 (order 2) and with bit 255 set
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x80,
    ],
    // Order 8 points and with bit 255 set
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x80,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0xd7,
    ],
    // p - 1 (order 2) and with bit 255 set
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ],
    // p (0 mod p) and with bit 255 set
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ],
    // p + 1 (1 mod p) and with bit 255 set
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ],
    // Explicit all-0xFF rejection (matches iOS `lowOrderPoints`)
    [0xFF; 32],
];

/// Constant-time check against `BLACKLISTED_X25519_POINTS`.
pub fn is_blacklisted_x25519_point(pk: &[u8; 32]) -> bool {
    let mut matched = 0u8;
    for bad in &BLACKLISTED_X25519_POINTS {
        let mut diff = 0u8;
        let mut i = 0usize;
        while i < 32 {
            diff |= pk[i] ^ bad[i];
            i += 1;
        }
        matched |= diff.ct_eq(&0u8).unwrap_u8();
    }
    matched != 0
}

/// Fast constant-time precondition check: rejects wrong lengths (`!= 32`) and all 15
/// iOS-blacklisted X25519 points (`BLACKLISTED_X25519_POINTS`), returning `Some([u8; 32])`
/// only when the key passes length + blacklist checks.
pub(crate) fn check_x25519_key_preconditions(public_key: &[u8]) -> Option<[u8; 32]> {
    let pk_arr: [u8; 32] = public_key.try_into().ok()?;
    if is_blacklisted_x25519_point(&pk_arr) {
        return None;
    }
    Some(pk_arr)
}

/// Validate a 32-byte X25519 public key, rejecting wrong lengths, all-`0xFF`,
/// and all RFC 7748 low-order / non-contributory points (order 1, 2, 4, 8).
pub fn validate_x25519_public_key(public_key: &[u8]) -> bool {
    let Some(pk_arr) = check_x25519_key_preconditions(public_key) else {
        return false;
    };
    // Defense-in-depth: multiplying by a clamped scalar (multiple of 8, coprime to both
    // curve prime order and twist prime order) maps any low-order point to all-zero.
    const PROBE_SCALAR: [u8; 32] = [0x42; 32];
    x25519_dh(&PROBE_SCALAR, &pk_arr).is_ok()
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

/// Validate a 32-byte Ed25519 public key: must decompress to a canonical curve point that is
/// not one of the 8 small-order torsion points (including `[0u8; 32]` and `[0x01, 0..0]`).
pub(crate) fn validate_ed25519_public_key(
    public_key: &[u8; 32],
) -> Result<VerifyingKey, CryptoError> {
    let vk = VerifyingKey::from_bytes(public_key).map_err(|_| CryptoError::WeakPublicKey)?;
    if vk.is_weak() || vk.to_bytes() != *public_key {
        return Err(CryptoError::WeakPublicKey);
    }
    Ok(vk)
}

/// Verify a 64-byte Ed25519 signature over `message` against a 32-byte public key.
///
/// Uses strict verification (`verify_strict`) and rejects small-order and non-canonical public keys.
pub fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk_arr): Result<[u8; 32], _> = public_key.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = signature.try_into() else {
        return false;
    };
    let Ok(vk) = validate_ed25519_public_key(&pk_arr) else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(message, &sig).is_ok()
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
    if !validate_x25519_public_key(&announcement.noise_public_key) {
        return false;
    }
    let derived_id = short_peer_id_bytes(&announcement.noise_public_key);
    if packet.sender_id.as_slice() != derived_id.as_slice() {
        return false;
    }
    verify_packet_signature(packet, &announcement.signing_public_key)
}

/// Overflow-safe QR timestamp freshness check per `NOISE_PEER_ID_BINDING.md`:
/// accepts iff `max_skew_secs >= 0 && |qr_timestamp_secs - now_secs| <= max_skew_secs`
/// using exact unsigned `abs_diff` (`u64`) so signed subtraction overflow or saturation
/// can never accept stale/extreme values even when `max_skew_secs == i64::MAX`.
pub fn is_qr_timestamp_fresh(qr_timestamp_secs: i64, now_secs: i64, max_skew_secs: i64) -> bool {
    if max_skew_secs < 0 {
        return false;
    }
    qr_timestamp_secs.abs_diff(now_secs) <= (max_skew_secs as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_x25519_public_key_rejects_low_order_and_all_ff() {
        let valid = X25519Keypair::generate().unwrap();
        assert!(validate_x25519_public_key(valid.public_key_bytes()));

        assert!(!validate_x25519_public_key(&[]));
        assert!(!validate_x25519_public_key(&[1u8; 31]));
        assert!(!validate_x25519_public_key(&[1u8; 33]));
        assert!(!validate_x25519_public_key(&[0xFF; 32]));

        // RFC 7748 low-order points (plus bit-255 cleared/set variants)
        let low_order: [[u8; 32]; 7] = [
            [0x00; 32],
            {
                let mut k = [0x00; 32];
                k[0] = 0x01;
                k
            },
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
                0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
                0x5f, 0x49, 0xb8, 0x00,
            ],
            [
                0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
                0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
                0xd0, 0x9f, 0x11, 0x57,
            ],
            [
                0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
            [
                0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
            [
                0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
        ];
        for mut pt in low_order {
            assert!(!validate_x25519_public_key(&pt));
            pt[31] ^= 0x80;
            assert!(!validate_x25519_public_key(&pt));
        }
    }
}
