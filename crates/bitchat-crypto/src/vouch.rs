//! Ed25519 signing and verification for 1-hop Web-of-Trust [`VouchAttestation`] payloads.

use bitchat_wire::{
    vouch_signing_preimage, VouchAttestation, VOUCH_FINGERPRINT_SIZE, VOUCH_SIGNING_KEY_SIZE,
};

use crate::error::CryptoError;
use crate::keys::{ed25519_sign, ed25519_verify, validate_ed25519_public_key};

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
    validate_ed25519_public_key(vouchee_signing_key)?;
    let preimage = vouch_signing_preimage(vouchee_fingerprint, vouchee_signing_key, timestamp_ms);
    let signature = ed25519_sign(voucher_ed25519_seed, &preimage)?;
    Ok(VouchAttestation {
        vouchee_fingerprint: *vouchee_fingerprint,
        vouchee_signing_key: *vouchee_signing_key,
        timestamp_ms,
        signature,
    })
}

/// Verifies both that `attestation.vouchee_signing_key` is a valid non-weak Ed25519 public key and
/// that `attestation.signature` verifies under `voucher_signing_key`.
pub fn verify_vouch_attestation(
    attestation: &VouchAttestation,
    voucher_signing_key: &[u8; 32],
) -> bool {
    if validate_ed25519_public_key(&attestation.vouchee_signing_key).is_err() {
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

    #[test]
    fn rejects_small_order_ed25519_vouchee_and_voucher_keys() {
        let voucher_seed = [0x11; 32];
        let voucher_pub = ed25519_derive_public_key(&voucher_seed).unwrap();
        let vouchee_pub = ed25519_derive_public_key(&[0x22; 32]).unwrap();
        let fp = [0xaa; 32];
        let ts = 1_700_000_000_000u64;

        let mut identity_point = [0u8; 32];
        identity_point[0] = 1;
        let zero_point = [0u8; 32];

        assert!(matches!(
            sign_vouch_attestation(&fp, &zero_point, ts, &voucher_seed),
            Err(CryptoError::WeakPublicKey)
        ));
        assert!(matches!(
            sign_vouch_attestation(&fp, &identity_point, ts, &voucher_seed),
            Err(CryptoError::WeakPublicKey)
        ));

        let mut forged_sig = [0u8; 64];
        forged_sig[0] = 1;
        let forged_att = VouchAttestation {
            vouchee_fingerprint: fp,
            vouchee_signing_key: vouchee_pub,
            timestamp_ms: ts,
            signature: forged_sig,
        };
        assert!(!verify_vouch_attestation(&forged_att, &identity_point));
        assert!(!verify_vouch_attestation(&forged_att, &zero_point));

        let weak_vouchee_att = VouchAttestation {
            vouchee_fingerprint: fp,
            vouchee_signing_key: zero_point,
            timestamp_ms: ts,
            signature: ed25519_sign(&voucher_seed, &vouch_signing_preimage(&fp, &zero_point, ts))
                .unwrap(),
        };
        assert!(!verify_vouch_attestation(&weak_vouchee_att, &voucher_pub));
    }
}
