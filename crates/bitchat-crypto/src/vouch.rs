//! Ed25519 signing and verification for 1-hop Web-of-Trust [`VouchAttestation`] payloads.

use ed25519_dalek::VerifyingKey;

use bitchat_wire::{
    vouch_signing_preimage, VouchAttestation, VOUCH_FINGERPRINT_SIZE, VOUCH_SIGNING_KEY_SIZE,
};

use crate::error::CryptoError;
use crate::keys::{ed25519_sign, ed25519_verify};

/// Signs a [`VouchAttestation`] using `voucher_ed25519_seed` over the 88-byte domain-separated
/// preimage `b"bitchat-vouch-v1" || vouchee_fingerprint || vouchee_signing_key || BE64(timestamp_ms)`.
///
/// Validates that `vouchee_signing_key` is a well-formed Ed25519 public key before signing.
pub fn sign_vouch_attestation(
    vouchee_fingerprint: &[u8; VOUCH_FINGERPRINT_SIZE],
    vouchee_signing_key: &[u8; VOUCH_SIGNING_KEY_SIZE],
    timestamp_ms: u64,
    voucher_ed25519_seed: &[u8; 32],
) -> Result<VouchAttestation, CryptoError> {
    VerifyingKey::from_bytes(vouchee_signing_key).map_err(|_| CryptoError::WeakPublicKey)?;
    let preimage = vouch_signing_preimage(vouchee_fingerprint, vouchee_signing_key, timestamp_ms);
    let signature = ed25519_sign(voucher_ed25519_seed, &preimage)?;
    Ok(VouchAttestation {
        vouchee_fingerprint: *vouchee_fingerprint,
        vouchee_signing_key: *vouchee_signing_key,
        timestamp_ms,
        signature,
    })
}

/// Verifies both that `attestation.vouchee_signing_key` is a valid Ed25519 public key and
/// that `attestation.signature` verifies under `voucher_signing_key`.
pub fn verify_vouch_attestation(
    attestation: &VouchAttestation,
    voucher_signing_key: &[u8; 32],
) -> bool {
    if VerifyingKey::from_bytes(&attestation.vouchee_signing_key).is_err() {
        return false;
    }
    let preimage = attestation.signing_preimage();
    ed25519_verify(voucher_signing_key, &preimage, &attestation.signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ed25519_derive_public_key;

    #[test]
    fn sign_and_verify_vouch_attestation_roundtrip_and_tamper_rejection() {
        let voucher_seed = [0x11; 32];
        let voucher_pub = ed25519_derive_public_key(&voucher_seed).unwrap();
        let vouchee_pub = ed25519_derive_public_key(&[0x22; 32]).unwrap();
        let other_pub = ed25519_derive_public_key(&[0x33; 32]).unwrap();
        let fp = [0xaa; 32];
        let ts = 1_700_000_000_000u64;

        let att = sign_vouch_attestation(&fp, &vouchee_pub, ts, &voucher_seed).unwrap();
        assert!(verify_vouch_attestation(&att, &voucher_pub));
        assert!(!verify_vouch_attestation(&att, &other_pub));

        let mut tampered_ts = att.clone();
        tampered_ts.timestamp_ms += 1;
        assert!(!verify_vouch_attestation(&tampered_ts, &voucher_pub));

        let mut tampered_fp = att.clone();
        tampered_fp.vouchee_fingerprint[0] ^= 0x01;
        assert!(!verify_vouch_attestation(&tampered_fp, &voucher_pub));
    }
}
