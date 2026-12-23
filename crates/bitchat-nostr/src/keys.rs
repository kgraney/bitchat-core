use hmac::{Hmac, Mac};
use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use k256::{ProjectivePoint, PublicKey, Scalar, Sec1Point, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::error::NostrError;

type HmacSha256 = Hmac<Sha256>;

/// Maximum HMAC-SHA256 rejection-sampling iterations for deterministic geohash identity derivation.
pub const GEOHASH_IDENTITY_MAX_ITERATIONS: u32 = 10;

/// Generated secp256k1 Nostr keypair (lowercase hex). `Debug` output omits the private key,
/// which is wiped from memory on drop.
#[derive(Clone, PartialEq, Eq)]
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

impl Drop for NostrKeypair {
    fn drop(&mut self) {
        self.private_key_hex.zeroize();
    }
}

/// Fill `buf` with cryptographically secure random bytes from the OS CSPRNG.
pub fn random_bytes(buf: &mut [u8]) -> Result<(), NostrError> {
    getrandom::getrandom(buf).map_err(|_| NostrError::CryptographicFailure)
}

/// Generate a fresh random secp256k1 keypair with x-only public key.
pub fn generate_keypair() -> Result<NostrKeypair, NostrError> {
    loop {
        let mut seed = [0u8; 32];
        random_bytes(&mut seed)?;
        if let Ok(sk) = SecretKey::from_slice(&seed) {
            let pub_hex = derive_xonly_public_key_bytes(&seed)?;
            let priv_hex = hex::encode(sk.to_bytes());
            seed.zeroize();
            return Ok(NostrKeypair {
                private_key_hex: priv_hex,
                public_key_hex: hex::encode(pub_hex),
            });
        }
        seed.zeroize();
    }
}

/// Derive a deterministic, unlinkable secp256k1 Nostr identity for a geohash string from a
/// device seed (`HMAC-SHA256(seed, lowercased_geohash || iteration_be32)` for `iteration` in
/// `0..10`, falling back to `SHA-256(seed || lowercased_geohash)`).
///
/// Matches canonical `bitchat-ios` `NostrIdentityBridge.deriveIdentity(forGeohash:)`:
/// - Always lowercases the geohash label so uppercase/lowercase cells derive the same key.
/// - Uses big-endian 32-bit iteration counters (identical to little-endian for `iteration == 0`,
///   which succeeds with probability $1 - 2^{-127}$, while unifying `iteration >= 1`).
pub fn derive_geohash_identity(seed: &[u8], geohash: &str) -> Result<NostrKeypair, NostrError> {
    if seed.is_empty() {
        return Err(NostrError::InvalidPrivateKey);
    }
    let normalized = normalize_derivation_label(geohash)?;
    let msg = normalized.as_bytes();

    for iteration in 0..GEOHASH_IDENTITY_MAX_ITERATIONS {
        let mut mac =
            HmacSha256::new_from_slice(seed).map_err(|_| NostrError::CryptographicFailure)?;
        mac.update(msg);
        mac.update(&iteration.to_be_bytes());
        let mut candidate: [u8; 32] = mac.finalize().into_bytes().into();
        if let Ok(sk) = SecretKey::from_slice(&candidate) {
            let pub_bytes = derive_xonly_public_key_bytes(&candidate)?;
            let priv_hex = hex::encode(sk.to_bytes());
            candidate.zeroize();
            return Ok(NostrKeypair {
                private_key_hex: priv_hex,
                public_key_hex: hex::encode(pub_bytes),
            });
        }
        candidate.zeroize();
    }

    let mut hasher = Sha256::new();
    hasher.update(seed);
    hasher.update(msg);
    let mut fallback: [u8; 32] = hasher.finalize().into();
    let res = match SecretKey::from_slice(&fallback) {
        Ok(sk) => {
            let pub_bytes = derive_xonly_public_key_bytes(&fallback)?;
            Ok(NostrKeypair {
                private_key_hex: hex::encode(sk.to_bytes()),
                public_key_hex: hex::encode(pub_bytes),
            })
        }
        Err(_) => Err(NostrError::InvalidPrivateKey),
    };
    fallback.zeroize();
    res
}

/// Derive a deterministic, unlinkable Nostr identity for a mesh-bridge rendezvous cell.
///
/// Uses the distinct HMAC label `"bridge|<lowercased_cell>"` so bridge identities can never
/// collide with ordinary geohash-chat identities for the same cell.
pub fn derive_bridge_identity(seed: &[u8], cell: &str) -> Result<NostrKeypair, NostrError> {
    let normalized_cell = normalize_derivation_label(cell)?;
    let label = bridge_derivation_label(&normalized_cell);
    derive_geohash_identity(seed, &label)
}

pub(crate) fn normalize_derivation_label(raw: &str) -> Result<String, NostrError> {
    if raw.is_empty() {
        return Err(NostrError::InvalidGeohash);
    }
    Ok(raw.to_ascii_lowercase())
}

pub(crate) fn bridge_derivation_label(normalized_cell: &str) -> String {
    let mut out = String::with_capacity(7 + normalized_cell.len());
    out.push_str("bridge|");
    out.push_str(normalized_cell);
    out
}

/// Validate that a 32-byte private key is in `1..n` for secp256k1.
pub fn is_valid_private_key(private_key: &[u8]) -> bool {
    private_key.len() == 32 && SecretKey::from_slice(private_key).is_ok()
}

/// Validate a 64-char hex private key.
pub fn is_valid_private_key_hex(private_key_hex: &str) -> bool {
    hex::decode(private_key_hex)
        .ok()
        .is_some_and(|b| is_valid_private_key(&b))
}

/// Derive the 32-byte BIP-340 x-only public key from a 32-byte secp256k1 private key.
pub fn derive_xonly_public_key_bytes(private_key: &[u8]) -> Result<[u8; 32], NostrError> {
    let key_arr: [u8; 32] = private_key
        .try_into()
        .map_err(|_| NostrError::InvalidPrivateKey)?;
    let signing =
        SigningKey::from_bytes((&key_arr).into()).map_err(|_| NostrError::InvalidPrivateKey)?;
    let vk = signing.verifying_key();
    let mut out = [0u8; 32];
    out.copy_from_slice(&vk.to_bytes());
    Ok(out)
}

/// Derive lowercase 64-char hex x-only public key from a 64-char hex private key.
pub fn derive_xonly_public_key_hex(private_key_hex: &str) -> Result<String, NostrError> {
    let mut priv_bytes = decode_hex_32(private_key_hex, NostrError::InvalidPrivateKey)?;
    let res = derive_xonly_public_key_bytes(&priv_bytes);
    priv_bytes.zeroize();
    Ok(hex::encode(res?))
}

/// Sign a 32-byte message hash with BIP-340 Schnorr using fresh 32-byte OS randomness.
pub fn sign_schnorr(private_key: &[u8], msg_hash_32: &[u8; 32]) -> Result<[u8; 64], NostrError> {
    let mut aux = [0u8; 32];
    random_bytes(&mut aux)?;
    let res = sign_schnorr_with_aux(private_key, msg_hash_32, &aux);
    aux.zeroize();
    res
}

/// Sign a 32-byte message hash with BIP-340 Schnorr using explicit auxiliary randomness (for deterministic tests).
pub fn sign_schnorr_with_aux(
    private_key: &[u8],
    msg_hash_32: &[u8; 32],
    aux_rand: &[u8; 32],
) -> Result<[u8; 64], NostrError> {
    let key_arr: [u8; 32] = private_key
        .try_into()
        .map_err(|_| NostrError::InvalidPrivateKey)?;
    let signing =
        SigningKey::from_bytes((&key_arr).into()).map_err(|_| NostrError::InvalidPrivateKey)?;
    let sig = signing
        .sign_raw(msg_hash_32, aux_rand)
        .map_err(|_| NostrError::CryptographicFailure)?;
    Ok(sig.to_bytes())
}

/// Verify a 64-byte BIP-340 Schnorr signature over a 32-byte message hash against a 32-byte x-only pubkey.
pub fn verify_schnorr(
    xonly_pubkey: &[u8; 32],
    msg_hash_32: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(xonly_pubkey.into()) else {
        return false;
    };
    let Ok(sig) = Signature::try_from(signature.as_slice()) else {
        return false;
    };
    vk.verify_raw(msg_hash_32, &sig).is_ok()
}

/// Compute NIP-44 v2 secp256k1 ECDH shared X coordinate (32 bytes):
/// lift `peer_xonly_pubkey` to even-Y (`0x02 || x`), multiply by `private_key`, return `shared_point.x`.
pub fn ecdh_xonly(private_key: &[u8], peer_xonly_pubkey: &[u8]) -> Result<[u8; 32], NostrError> {
    let compressed = ecdh_compressed_with_parity(private_key, peer_xonly_pubkey, false)?;
    let mut x = [0u8; 32];
    x.copy_from_slice(&compressed[1..33]);
    Ok(x)
}

/// Compute BitChat legacy `v2:` ECDH compressed shared point (33 bytes: `0x02|0x03 || x32`).
///
/// Lifts a 32-byte x-only peer pubkey with either even Y (`odd_y = false`, prefix `0x02`)
/// or odd Y (`odd_y = true`, prefix `0x03`), multiplies by `private_key`, and returns the
/// 33-byte SEC1 compressed representation of the resulting shared point.
pub fn ecdh_compressed_with_parity(
    private_key: &[u8],
    peer_xonly_pubkey: &[u8],
    odd_y: bool,
) -> Result<[u8; 33], NostrError> {
    if private_key.len() != 32 {
        return Err(NostrError::InvalidPrivateKey);
    }
    if peer_xonly_pubkey.len() != 32 {
        return Err(NostrError::InvalidPublicKey);
    }

    let mut sec1 = [0u8; 33];
    sec1[0] = if odd_y { 0x03 } else { 0x02 };
    sec1[1..33].copy_from_slice(peer_xonly_pubkey);

    ecdh_compressed_from_sec1(private_key, &sec1)
}

/// Compute 33-byte compressed shared point from a 32-byte private key and 33-byte compressed SEC1 pubkey.
pub fn ecdh_compressed_from_sec1(
    private_key: &[u8],
    compressed_pubkey_33: &[u8],
) -> Result<[u8; 33], NostrError> {
    if compressed_pubkey_33.len() != 33 {
        return Err(NostrError::InvalidPublicKey);
    }
    let sk = SecretKey::from_slice(private_key).map_err(|_| NostrError::InvalidPrivateKey)?;
    let encoded =
        Sec1Point::from_bytes(compressed_pubkey_33).map_err(|_| NostrError::InvalidPublicKey)?;
    let pk = PublicKey::from_sec1_point(&encoded);
    if bool::from(pk.is_none()) {
        return Err(NostrError::InvalidPublicKey);
    }
    let pk = pk.unwrap();

    let scalar: Scalar = *sk.to_nonzero_scalar().as_ref();
    let shared_proj = ProjectivePoint::from(pk.as_affine()) * scalar;
    let shared_affine = shared_proj.to_affine();
    let shared_encoded = shared_affine.to_sec1_point(true);
    let bytes = shared_encoded.as_bytes();
    if bytes.len() != 33 {
        return Err(NostrError::CryptographicFailure);
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(bytes);
    Ok(out)
}

pub(crate) fn is_lowercase_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn decode_hex_32(hex_str: &str, err: NostrError) -> Result<[u8; 32], NostrError> {
    if hex_str.len() != 64 {
        return Err(err);
    }
    let bytes = hex::decode(hex_str).map_err(|_| err.clone())?;
    bytes.try_into().map_err(|_| err)
}

pub(crate) fn decode_hex_64(hex_str: &str, err: NostrError) -> Result<[u8; 64], NostrError> {
    if hex_str.len() != 128 {
        return Err(err);
    }
    let bytes = hex::decode(hex_str).map_err(|_| err.clone())?;
    bytes.try_into().map_err(|_| err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypair_debug_output_hides_the_private_key() {
        let kp = generate_keypair().unwrap();
        let shown = format!("{kp:?}");
        assert!(!shown.contains(&kp.private_key_hex));
        assert!(shown.contains(&kp.public_key_hex));
    }

    #[test]
    fn geohash_identity_is_deterministic_case_insensitive_and_domain_separated() {
        let seed = [0x42u8; 32];
        let kp_lower = derive_geohash_identity(&seed, "9q8yyk").unwrap();
        let kp_upper = derive_geohash_identity(&seed, "9Q8YYK").unwrap();
        assert_eq!(kp_lower, kp_upper);
        assert!(is_valid_private_key_hex(&kp_lower.private_key_hex));
        assert_eq!(
            derive_xonly_public_key_hex(&kp_lower.private_key_hex).unwrap(),
            kp_lower.public_key_hex
        );

        // Matches HMAC-SHA256(seed, "9q8yyk" || 0u32.to_be_bytes())
        let mut mac = HmacSha256::new_from_slice(&seed).unwrap();
        mac.update(b"9q8yyk");
        mac.update(&0u32.to_be_bytes());
        let expected_priv = hex::encode(mac.finalize().into_bytes());
        assert_eq!(kp_lower.private_key_hex, expected_priv);

        // Bridge rendezvous identity must never collide with geohash chat identity
        let bridge_lower = derive_bridge_identity(&seed, "9q8yyk").unwrap();
        let bridge_upper = derive_bridge_identity(&seed, "9Q8YYK").unwrap();
        assert_eq!(bridge_lower, bridge_upper);
        assert_ne!(bridge_lower.private_key_hex, kp_lower.private_key_hex);
        assert_ne!(bridge_lower.public_key_hex, kp_lower.public_key_hex);

        // Equivalent to calling derive_geohash_identity with "bridge|9q8yyk"
        assert_eq!(
            bridge_lower,
            derive_geohash_identity(&seed, "bridge|9q8yyk").unwrap()
        );
    }

    #[test]
    fn geohash_identity_rejects_empty_seed_or_geohash() {
        let seed = [0x11u8; 32];
        assert!(matches!(
            derive_geohash_identity(&[], "9q8yyk"),
            Err(NostrError::InvalidPrivateKey)
        ));
        assert!(matches!(
            derive_geohash_identity(&seed, ""),
            Err(NostrError::InvalidGeohash)
        ));
        assert!(matches!(
            derive_bridge_identity(&seed, ""),
            Err(NostrError::InvalidGeohash)
        ));
        assert!(matches!(
            derive_bridge_identity(&[], "9q8yyk"),
            Err(NostrError::InvalidPrivateKey)
        ));
    }

    #[test]
    fn different_seeds_or_cells_produce_unlinkable_identities() {
        let seed_a = [0x01u8; 32];
        let seed_b = [0x02u8; 32];
        assert_ne!(
            derive_geohash_identity(&seed_a, "u4pru").unwrap(),
            derive_geohash_identity(&seed_b, "u4pru").unwrap()
        );
        assert_ne!(
            derive_geohash_identity(&seed_a, "u4pru").unwrap(),
            derive_geohash_identity(&seed_a, "u4prv").unwrap()
        );
    }
}
