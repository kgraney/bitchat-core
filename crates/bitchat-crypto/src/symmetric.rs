use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::cipher::NoiseCipherState;
use crate::error::CryptoError;

type HmacSha256 = Hmac<Sha256>;

/// Compute a standard SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Noise Protocol SymmetricState (SHA-256 + ChaChaPoly).
pub struct NoiseSymmetricState {
    cipher_state: NoiseCipherState,
    ck: [u8; 32],
    h: [u8; 32],
}

impl Drop for NoiseSymmetricState {
    fn drop(&mut self) {
        self.ck.zeroize();
        self.h.zeroize();
    }
}

impl NoiseSymmetricState {
    pub fn new(protocol_name: &str) -> Self {
        let name_bytes = protocol_name.as_bytes();
        let mut h = [0u8; 32];
        if name_bytes.len() <= 32 {
            h[..name_bytes.len()].copy_from_slice(name_bytes);
        } else {
            let digest = Sha256::digest(name_bytes);
            h.copy_from_slice(&digest);
        }
        Self {
            cipher_state: NoiseCipherState::empty(),
            ck: h,
            h,
        }
    }

    pub fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(data);
        let digest = hasher.finalize();
        self.h.copy_from_slice(&digest);
    }

    pub fn mix_key(&mut self, input_key_material: &[u8]) {
        let (new_ck, mut temp_k) = hkdf2(&self.ck, input_key_material);
        self.ck.zeroize();
        self.ck = new_ck;
        self.cipher_state.initialize_key(temp_k);
        temp_k.zeroize();
    }

    pub fn has_cipher_key(&self) -> bool {
        self.cipher_state.has_key()
    }

    pub(crate) fn clone_state(&self) -> Self {
        Self {
            cipher_state: self.cipher_state.clone_state(),
            ck: self.ck,
            h: self.h,
        }
    }

    pub fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let ciphertext = if self.cipher_state.has_key() {
            self.cipher_state.encrypt_with_ad(&self.h, plaintext)?
        } else {
            plaintext.to_vec()
        };
        self.mix_hash(&ciphertext);
        Ok(ciphertext)
    }

    pub fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let plaintext = if self.cipher_state.has_key() {
            self.cipher_state.decrypt_with_ad(&self.h, ciphertext)?
        } else {
            ciphertext.to_vec()
        };
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    pub fn handshake_hash(&self) -> [u8; 32] {
        self.h
    }

    pub fn split(
        self,
        use_extracted_nonce: bool,
    ) -> (NoiseCipherState, NoiseCipherState, [u8; 32]) {
        let (mut k1, mut k2) = hkdf2(&self.ck, &[]);
        let h = self.h;
        let c1 = NoiseCipherState::with_key(k1, use_extracted_nonce);
        let c2 = NoiseCipherState::with_key(k2, use_extracted_nonce);
        k1.zeroize();
        k2.zeroize();
        (c1, c2, h)
    }
}

/// Noise Protocol HKDF(chaining_key, input_key_material, 2) using HMAC-SHA256.
fn hkdf2(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut temp_key = hmac_sha256(chaining_key, &[ikm]);
    let out1 = hmac_sha256(&temp_key, &[&[0x01]]);
    let out2 = hmac_sha256(&temp_key, &[&out1, &[0x02]]);
    temp_key.zeroize();
    (out1, out2)
}

fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts 32-byte key");
    for part in parts {
        mac.update(part);
    }
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}
