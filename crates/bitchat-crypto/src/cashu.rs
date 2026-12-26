//! Cashu NUT-00 Blind Diffie-Hellman Key Exchange (BDHKE) and NUT-12 offline DLEQ proof
//! verification/generation over secp256k1 (`k256`).
//!
//! Matches Cashu NUT-00, NUT-12, and iOS `CashuProtocol.swift` byte-for-byte:
//! - `hash_to_curve`: `SHA256("Secp256k1_HashToCurve_Cashu_" || msg)` then iterative
//!   `0x02 || SHA256(msg_hash || counter_le32)` for `counter in 0..65_536`.
//! - BDHKE: `B_ = Y + r*G`, `C_ = k*B_`, `C = C_ - r*K`, mint verify `k*Y == C`.
//! - NUT-12 DLEQ `hash_e`: `SHA256((hex_uncompressed(R1) || hex_uncompressed(R2) ||
//!   hex_uncompressed(K) || hex_uncompressed(P2)).as_bytes())` using lowercase 65-byte SEC1 hex.

use bitchat_wire::{CashuBlindSignature, CashuBlindedMessage, CashuDleq, CashuProof};
use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::elliptic_curve::Group;
use k256::{ProjectivePoint, PublicKey, Scalar, Sec1Point, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const CASHU_HASH_TO_CURVE_DOMAIN: &[u8] = b"Secp256k1_HashToCurve_Cashu_";
pub const CASHU_HASH_TO_CURVE_MAX_ATTEMPTS: u32 = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CashuCryptoError {
    #[error("hash_to_curve failed to find a valid secp256k1 point")]
    HashToCurveFailed,
    #[error("invalid secp256k1 scalar or private key")]
    InvalidScalar,
    #[error("invalid secp256k1 compressed public key")]
    InvalidPoint,
    #[error("result was the point at infinity")]
    PointAtInfinity,
    #[error("invalid hex encoding")]
    InvalidHex,
    #[error("invalid amount or keyset ID")]
    InvalidInput,
    #[error("DLEQ proof verification failed")]
    InvalidDleqProof,
    #[error("system CSPRNG failure")]
    RandomGenerationFailed,
}

/// Client-side blinded output draft retaining the blinding secret (`secret`, `r`) until unblinding.
#[derive(Clone, PartialEq, Eq)]
pub struct CashuBlindedDraft {
    pub amount: u64,
    pub keyset_id: String,
    pub secret: String,
    pub blinding_factor_hex: String,
    pub blinded_message: CashuBlindedMessage,
}

impl std::fmt::Debug for CashuBlindedDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CashuBlindedDraft")
            .field("amount", &self.amount)
            .field("keyset_id", &self.keyset_id)
            .field("secret", &"<redacted>")
            .field("blinding_factor_hex", &"<redacted>")
            .field("blinded_message", &self.blinded_message)
            .finish()
    }
}

impl Drop for CashuBlindedDraft {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.blinding_factor_hex.zeroize();
    }
}

/// Stack-allocated decomposition of `amount` into strictly ascending powers of 2.
pub(crate) fn cashu_split_amount_stack(amount: u64) -> ([u64; 64], usize) {
    let mut out = [0u64; 64];
    let mut count = 0usize;
    let mut bit: u64 = 1;
    let mut remaining = amount;
    while remaining > 0 {
        if (remaining & 1) != 0 {
            out[count] = bit;
            count += 1;
        }
        remaining >>= 1;
        bit = bit.wrapping_shl(1);
    }
    (out, count)
}

/// Decomposes `amount` into strictly ascending power-of-2 Cashu denominations summing to `amount`.
pub fn cashu_split_amount_to_denominations(amount: u64) -> Vec<u64> {
    let (buf, len) = cashu_split_amount_stack(amount);
    buf[..len].to_vec()
}

/// NUT-00 `hash_to_curve(message)` returning the 33-byte SEC1 compressed curve point `Y`.
pub fn cashu_hash_to_curve(message: &[u8]) -> Result<[u8; 33], CashuCryptoError> {
    let mut domain_hasher = Sha256::new();
    domain_hasher.update(CASHU_HASH_TO_CURVE_DOMAIN);
    domain_hasher.update(message);
    let msg_hash: [u8; 32] = domain_hasher.finalize().into();

    let mut candidate = [0u8; 33];
    candidate[0] = 0x02;
    for counter in 0..CASHU_HASH_TO_CURVE_MAX_ATTEMPTS {
        let mut h = Sha256::new();
        h.update(msg_hash);
        h.update(counter.to_le_bytes());
        let x: [u8; 32] = h.finalize().into();
        candidate[1..33].copy_from_slice(&x);
        if let Ok(sec1) = Sec1Point::from_bytes(candidate) {
            let pk = PublicKey::from_sec1_point(&sec1);
            if bool::from(pk.is_some()) {
                return Ok(candidate);
            }
        }
    }
    Err(CashuCryptoError::HashToCurveFailed)
}

/// Returns lowercase 66-char hex `Y = hash_to_curve(secret.as_bytes())` (used in NUT-07 `/v1/checkstate`).
pub fn cashu_secret_point_y_hex(secret: &str) -> Result<String, CashuCryptoError> {
    Ok(hex::encode(cashu_hash_to_curve(secret.as_bytes())?))
}

fn parse_compressed_point(hex_str: &str) -> Result<ProjectivePoint, CashuCryptoError> {
    let raw = hex::decode(hex_str.trim()).map_err(|_| CashuCryptoError::InvalidHex)?;
    if raw.len() != 33 || (raw[0] != 0x02 && raw[0] != 0x03) {
        return Err(CashuCryptoError::InvalidPoint);
    }
    let sec1 = Sec1Point::from_bytes(&raw).map_err(|_| CashuCryptoError::InvalidPoint)?;
    let pk = PublicKey::from_sec1_point(&sec1);
    if bool::from(pk.is_none()) {
        return Err(CashuCryptoError::InvalidPoint);
    }
    Ok(ProjectivePoint::from(pk.unwrap().as_affine()))
}

fn point_to_compressed_hex(point: ProjectivePoint) -> Result<String, CashuCryptoError> {
    if bool::from(point.is_identity()) {
        return Err(CashuCryptoError::PointAtInfinity);
    }
    let enc = point.to_affine().to_sec1_point(true);
    let bytes = enc.as_bytes();
    if bytes.len() != 33 {
        return Err(CashuCryptoError::InvalidPoint);
    }
    Ok(hex::encode(bytes))
}

fn point_to_uncompressed_hex(point: ProjectivePoint) -> Result<String, CashuCryptoError> {
    if bool::from(point.is_identity()) {
        return Err(CashuCryptoError::PointAtInfinity);
    }
    let enc = point.to_affine().to_sec1_point(false);
    let bytes = enc.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(CashuCryptoError::InvalidPoint);
    }
    Ok(hex::encode(bytes))
}

fn parse_nonzero_scalar_hex(hex_str: &str) -> Result<Scalar, CashuCryptoError> {
    let mut raw = hex::decode(hex_str.trim()).map_err(|_| CashuCryptoError::InvalidHex)?;
    if raw.len() != 32 {
        raw.zeroize();
        return Err(CashuCryptoError::InvalidScalar);
    }
    let res = SecretKey::from_slice(&raw)
        .map(|sk| *sk.to_nonzero_scalar().as_ref())
        .map_err(|_| CashuCryptoError::InvalidScalar);
    raw.zeroize();
    res
}

fn random_nonzero_scalar_only() -> Result<Scalar, CashuCryptoError> {
    let mut buf = [0u8; 32];
    for _ in 0..64 {
        getrandom::getrandom(&mut buf).map_err(|_| CashuCryptoError::RandomGenerationFailed)?;
        if let Ok(sk) = SecretKey::from_slice(&buf) {
            let scalar = *sk.to_nonzero_scalar().as_ref();
            buf.zeroize();
            return Ok(scalar);
        }
    }
    buf.zeroize();
    Err(CashuCryptoError::RandomGenerationFailed)
}

fn random_nonzero_scalar() -> Result<(Scalar, String), CashuCryptoError> {
    let mut buf = [0u8; 32];
    for _ in 0..64 {
        getrandom::getrandom(&mut buf).map_err(|_| CashuCryptoError::RandomGenerationFailed)?;
        if let Ok(sk) = SecretKey::from_slice(&buf) {
            let scalar = *sk.to_nonzero_scalar().as_ref();
            let hex_s = hex::encode(buf);
            buf.zeroize();
            return Ok((scalar, hex_s));
        }
    }
    buf.zeroize();
    Err(CashuCryptoError::RandomGenerationFailed)
}

fn random_secret_hex() -> Result<String, CashuCryptoError> {
    let mut buf = [0u8; 32];
    getrandom::getrandom(&mut buf).map_err(|_| CashuCryptoError::RandomGenerationFailed)?;
    let out = hex::encode(buf);
    buf.zeroize();
    Ok(out)
}

/// Creates a NUT-00 blinded message `B_ = hash_to_curve(secret) + r*G`.
///
/// When `secret_override` or `blinding_factor_hex_override` are `None`, fresh 32-byte OS CSPRNG
/// values are generated.
pub fn cashu_blind_message(
    amount: u64,
    keyset_id: &str,
    secret_override: Option<&str>,
    blinding_factor_hex_override: Option<&str>,
) -> Result<CashuBlindedDraft, CashuCryptoError> {
    if amount == 0 || keyset_id.trim().is_empty() {
        return Err(CashuCryptoError::InvalidInput);
    }
    let secret = match secret_override {
        Some(s) if !s.is_empty() => s.to_string(),
        Some(_) => return Err(CashuCryptoError::InvalidInput),
        None => random_secret_hex()?,
    };
    let (r_scalar, r_hex) = match blinding_factor_hex_override {
        Some(hex_r) => {
            let s = parse_nonzero_scalar_hex(hex_r)?;
            (s, hex_r.trim().to_ascii_lowercase())
        }
        None => random_nonzero_scalar()?,
    };

    let y_bytes = cashu_hash_to_curve(secret.as_bytes())?;
    let y_point = parse_compressed_point(&hex::encode(y_bytes))?;
    let b_prime = y_point + (ProjectivePoint::GENERATOR * r_scalar);
    let b_prime_hex = point_to_compressed_hex(b_prime)?;

    Ok(CashuBlindedDraft {
        amount,
        keyset_id: keyset_id.trim().to_string(),
        secret,
        blinding_factor_hex: r_hex,
        blinded_message: CashuBlindedMessage {
            amount,
            id: keyset_id.trim().to_string(),
            b_: b_prime_hex,
        },
    })
}

/// Mint-side NUT-00 blind signing: `C_ = k * B_`.
pub fn cashu_sign_blinded_message(
    b_prime_hex: &str,
    mint_privkey_hex: &str,
) -> Result<String, CashuCryptoError> {
    let b_prime = parse_compressed_point(b_prime_hex)?;
    let k = parse_nonzero_scalar_hex(mint_privkey_hex)?;
    point_to_compressed_hex(b_prime * k)
}

/// Client-side NUT-00 unblinding: `C = C_ - r * K`.
pub fn cashu_unblind_signature(
    c_prime_hex: &str,
    blinding_factor_hex: &str,
    mint_pubkey_hex: &str,
) -> Result<String, CashuCryptoError> {
    let c_prime = parse_compressed_point(c_prime_hex)?;
    let r = parse_nonzero_scalar_hex(blinding_factor_hex)?;
    let k_pub = parse_compressed_point(mint_pubkey_hex)?;
    let c = c_prime - (k_pub * r);
    point_to_compressed_hex(c)
}

/// Mint-side NUT-00 proof verification: checks `k * hash_to_curve(secret) == C`.
pub fn cashu_verify_proof_with_mint_key(
    secret: &str,
    c_hex: &str,
    mint_privkey_hex: &str,
) -> Result<bool, CashuCryptoError> {
    let y_bytes = cashu_hash_to_curve(secret.as_bytes())?;
    let y_point = parse_compressed_point(&hex::encode(y_bytes))?;
    let k = parse_nonzero_scalar_hex(mint_privkey_hex)?;
    let expected = point_to_compressed_hex(y_point * k)?;
    let actual = point_to_compressed_hex(parse_compressed_point(c_hex)?)?;
    Ok(expected == actual)
}

fn nut12_dleq_hash_e(
    r1: ProjectivePoint,
    r2: ProjectivePoint,
    k_pub: ProjectivePoint,
    p2: ProjectivePoint,
) -> Result<[u8; 32], CashuCryptoError> {
    let concat = format!(
        "{}{}{}{}",
        point_to_uncompressed_hex(r1)?,
        point_to_uncompressed_hex(r2)?,
        point_to_uncompressed_hex(k_pub)?,
        point_to_uncompressed_hex(p2)?,
    );
    Ok(Sha256::digest(concat.as_bytes()).into())
}

/// Verifies a NUT-12 offline DLEQ proof against `secret`, unblinded `C`, and the mint's
/// denomination public key `K` (33-byte compressed SEC1 hex).
///
/// - When `dleq.r` is `Some(r_hex)`: reconstructs `P1 = B_ = Y + r*G` and `P2 = C_ = C + r*K`
///   (Alice -> Carol proof format). Fails closed if `r` is malformed.
/// - When `dleq.r` is `None`: verifies directly over `P1 = Y` and `P2 = C`.
pub fn cashu_verify_dleq(
    secret: &str,
    c_hex: &str,
    dleq: &CashuDleq,
    mint_pubkey_hex: &str,
) -> bool {
    let Ok(y_bytes) = cashu_hash_to_curve(secret.as_bytes()) else {
        return false;
    };
    let Ok(y_pt) = parse_compressed_point(&hex::encode(y_bytes)) else {
        return false;
    };
    let Ok(c_pt) = parse_compressed_point(c_hex) else {
        return false;
    };
    let Ok(k_pub) = parse_compressed_point(mint_pubkey_hex) else {
        return false;
    };
    let Ok(e_scalar) = parse_nonzero_scalar_hex(&dleq.e) else {
        return false;
    };
    let Ok(s_scalar) = parse_nonzero_scalar_hex(&dleq.s) else {
        return false;
    };
    let Ok(e_expected_bytes) = hex::decode(dleq.e.trim()) else {
        return false;
    };
    if e_expected_bytes.len() != 32 {
        return false;
    }

    let (p1, p2) = match &dleq.r {
        Some(r_hex) => {
            let Ok(r_scalar) = parse_nonzero_scalar_hex(r_hex) else {
                return false;
            };
            (
                y_pt + (ProjectivePoint::GENERATOR * r_scalar),
                c_pt + (k_pub * r_scalar),
            )
        }
        None => (y_pt, c_pt),
    };

    let r1 = (ProjectivePoint::GENERATOR * s_scalar) - (k_pub * e_scalar);
    let r2 = (p1 * s_scalar) - (p2 * e_scalar);
    let Ok(e_actual) = nut12_dleq_hash_e(r1, r2, k_pub, p2) else {
        return false;
    };
    e_actual.as_slice() == e_expected_bytes.as_slice()
}

/// Verifies a mint-returned NUT-12 DLEQ proof directly over blinded `(B_, C_)` before unblinding.
pub fn cashu_verify_blind_signature_dleq(
    b_prime_hex: &str,
    c_prime_hex: &str,
    dleq: &CashuDleq,
    mint_pubkey_hex: &str,
) -> bool {
    let Ok(b_prime) = parse_compressed_point(b_prime_hex) else {
        return false;
    };
    let Ok(c_prime) = parse_compressed_point(c_prime_hex) else {
        return false;
    };
    let Ok(k_pub) = parse_compressed_point(mint_pubkey_hex) else {
        return false;
    };
    let Ok(e_scalar) = parse_nonzero_scalar_hex(&dleq.e) else {
        return false;
    };
    let Ok(s_scalar) = parse_nonzero_scalar_hex(&dleq.s) else {
        return false;
    };
    let Ok(e_expected_bytes) = hex::decode(dleq.e.trim()) else {
        return false;
    };
    if e_expected_bytes.len() != 32 {
        return false;
    }

    let r1 = (ProjectivePoint::GENERATOR * s_scalar) - (k_pub * e_scalar);
    let r2 = (b_prime * s_scalar) - (c_prime * e_scalar);
    let Ok(e_actual) = nut12_dleq_hash_e(r1, r2, k_pub, c_prime) else {
        return false;
    };
    e_actual.as_slice() == e_expected_bytes.as_slice()
}

/// Mint-side NUT-12 DLEQ proof generator for `(B_, C_ = k * B_)` with optional deterministic nonce `p`.
pub fn cashu_create_dleq_proof(
    b_prime_hex: &str,
    c_prime_hex: &str,
    mint_privkey_hex: &str,
    nonce_p_hex_override: Option<&str>,
) -> Result<CashuDleq, CashuCryptoError> {
    let b_prime = parse_compressed_point(b_prime_hex)?;
    let c_prime = parse_compressed_point(c_prime_hex)?;
    let mut k = parse_nonzero_scalar_hex(mint_privkey_hex)?;
    let k_pub = ProjectivePoint::GENERATOR * k;

    let mut p = match nonce_p_hex_override {
        Some(ph) => parse_nonzero_scalar_hex(ph)?,
        None => random_nonzero_scalar_only()?,
    };

    let r1 = ProjectivePoint::GENERATOR * p;
    let r2 = b_prime * p;
    let e_bytes = match nut12_dleq_hash_e(r1, r2, k_pub, c_prime) {
        Ok(b) => b,
        Err(err) => {
            k.zeroize();
            p.zeroize();
            return Err(err);
        }
    };
    let e_hex = hex::encode(e_bytes);
    let e_scalar = match parse_nonzero_scalar_hex(&e_hex) {
        Ok(s) => s,
        Err(err) => {
            k.zeroize();
            p.zeroize();
            return Err(err);
        }
    };
    let s_scalar = p + (e_scalar * k);
    k.zeroize();
    p.zeroize();
    let s_hex = hex::encode(s_scalar.to_bytes());

    Ok(CashuDleq {
        e: e_hex,
        s: s_hex,
        r: None,
    })
}

/// Unblinds a mint `CashuBlindSignature` for `draft`, verifying the mint's optional NUT-12 DLEQ
/// proof fail-closed (and attaching `draft.blinding_factor_hex` as `dleq.r` for offline Carol verification).
pub fn cashu_unblind_verified_proof(
    draft: &CashuBlindedDraft,
    signature: &CashuBlindSignature,
    mint_pubkey_hex: &str,
) -> Result<CashuProof, CashuCryptoError> {
    if signature.amount != draft.amount || signature.id != draft.keyset_id {
        return Err(CashuCryptoError::InvalidInput);
    }
    let attached_dleq = match &signature.dleq {
        Some(mint_dleq) => {
            if !cashu_verify_blind_signature_dleq(
                &draft.blinded_message.b_,
                &signature.c_,
                mint_dleq,
                mint_pubkey_hex,
            ) {
                return Err(CashuCryptoError::InvalidDleqProof);
            }
            Some(CashuDleq {
                e: mint_dleq.e.to_ascii_lowercase(),
                s: mint_dleq.s.to_ascii_lowercase(),
                r: Some(draft.blinding_factor_hex.clone()),
            })
        }
        None => None,
    };

    let c = cashu_unblind_signature(&signature.c_, &draft.blinding_factor_hex, mint_pubkey_hex)?;
    Ok(CashuProof {
        id: draft.keyset_id.clone(),
        amount: draft.amount,
        secret: draft.secret.clone(),
        c,
        dleq: attached_dleq,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nut00_bdhke_and_nut12_dleq_end_to_end_alice_mint_carol() {
        // Mint denomination private key k and public key K = k*G
        let mint_priv_hex = "0000000000000000000000000000000000000000000000000000000000000007";
        let k = parse_nonzero_scalar_hex(mint_priv_hex).unwrap();
        let mint_pub_hex = point_to_compressed_hex(ProjectivePoint::GENERATOR * k).unwrap();

        // Alice blinds a 64-sat output
        let draft =
            cashu_blind_message(64, "00ad268c4d1f5826", Some("alice-secret-64"), None).unwrap();
        assert_eq!(draft.blinded_message.b_.len(), 66);

        // Mint signs B_ -> C_ and generates NUT-12 DLEQ proof
        let c_prime = cashu_sign_blinded_message(&draft.blinded_message.b_, mint_priv_hex).unwrap();
        let mint_dleq =
            cashu_create_dleq_proof(&draft.blinded_message.b_, &c_prime, mint_priv_hex, None)
                .unwrap();
        let blind_sig = CashuBlindSignature {
            amount: 64,
            id: "00ad268c4d1f5826".into(),
            c_: c_prime,
            dleq: Some(mint_dleq),
        };

        // Alice verifies DLEQ and unblinds -> gets proof with `dleq.r` attached for Carol
        let proof = cashu_unblind_verified_proof(&draft, &blind_sig, &mint_pub_hex).unwrap();
        assert!(cashu_verify_proof_with_mint_key(&proof.secret, &proof.c, mint_priv_hex).unwrap());

        // Carol verifies DLEQ completely offline using only mint public key K!
        let carol_dleq = proof.dleq.as_ref().unwrap();
        assert!(cashu_verify_dleq(
            &proof.secret,
            &proof.c,
            carol_dleq,
            &mint_pub_hex
        ));

        // Tampered secret, tampered C, malformed r, or wrong mint key all fail closed!
        assert!(!cashu_verify_dleq(
            "wrong-secret",
            &proof.c,
            carol_dleq,
            &mint_pub_hex
        ));
        let mut bad_r = carol_dleq.clone();
        bad_r.r = Some("zz".repeat(32));
        assert!(!cashu_verify_dleq(
            &proof.secret,
            &proof.c,
            &bad_r,
            &mint_pub_hex
        ));
        let other_k =
            point_to_compressed_hex(ProjectivePoint::GENERATOR * (k + Scalar::ONE)).unwrap();
        assert!(!cashu_verify_dleq(
            &proof.secret,
            &proof.c,
            carol_dleq,
            &other_k
        ));

        // Amount power-of-2 decomposition
        assert_eq!(cashu_split_amount_to_denominations(0), Vec::<u64>::new());
        assert_eq!(cashu_split_amount_to_denominations(21), vec![1, 4, 16]);
        assert_eq!(cashu_split_amount_to_denominations(100), vec![4, 32, 64]);
    }
}
