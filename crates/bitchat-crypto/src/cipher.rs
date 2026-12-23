use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use zeroize::Zeroize;

use crate::error::CryptoError;

/// Size of the big-endian transport nonce prefix in BitChat Noise transport mode.
pub const TRANSPORT_NONCE_BYTES: usize = 4;
/// Size of the Poly1305 authentication tag.
pub const POLY1305_TAG_BYTES: usize = 16;
/// Total per-message overhead added by BitChat transport encryption (`4 + 16 = 20` bytes).
pub const TRANSPORT_CIPHERTEXT_OVERHEAD: usize = TRANSPORT_NONCE_BYTES + POLY1305_TAG_BYTES;
/// Sliding-window replay protection size (matches iOS and Android).
pub const REPLAY_WINDOW_SIZE: u64 = 1024;

const REPLAY_RING_WORDS: usize = 32;
const REPLAY_RING_MASK: u64 = 31;

/// Noise Protocol CipherState (ChaCha20-Poly1305) with optional BitChat 4-byte
/// extracted transport nonce + RFC 6479 / WireGuard 1024-packet sliding-window replay protection.
pub struct NoiseCipherState {
    key: Option<[u8; 32]>,
    nonce: u64,
    use_extracted_nonce: bool,
    highest_received_nonce: u64,
    replay_ring: [u64; REPLAY_RING_WORDS],
}

impl Drop for NoiseCipherState {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.key {
            k.zeroize();
        }
        self.key = None;
        self.nonce = 0;
        self.highest_received_nonce = 0;
        self.replay_ring.zeroize();
    }
}

impl NoiseCipherState {
    pub fn empty() -> Self {
        Self {
            key: None,
            nonce: 0,
            use_extracted_nonce: false,
            highest_received_nonce: 0,
            replay_ring: [0u64; REPLAY_RING_WORDS],
        }
    }

    pub fn with_key(key: [u8; 32], use_extracted_nonce: bool) -> Self {
        Self {
            key: Some(key),
            nonce: 0,
            use_extracted_nonce,
            highest_received_nonce: 0,
            replay_ring: [0u64; REPLAY_RING_WORDS],
        }
    }

    pub fn initialize_key(&mut self, key: [u8; 32]) {
        if let Some(ref mut old) = self.key {
            old.zeroize();
        }
        self.key = Some(key);
        self.nonce = 0;
        self.highest_received_nonce = 0;
        self.replay_ring.zeroize();
    }

    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }

    pub fn current_nonce(&self) -> u64 {
        self.nonce
    }

    /// Internal snapshot used by `NoiseHandshakeState` for transactional rollback on failed messages.
    pub(crate) fn clone_state(&self) -> Self {
        Self {
            key: self.key,
            nonce: self.nonce,
            use_extracted_nonce: self.use_extracted_nonce,
            highest_received_nonce: self.highest_received_nonce,
            replay_ring: self.replay_ring,
        }
    }

    /// Standard Noise rekey: `k = ENCRYPT(k, 2^64 - 1, "", [0u8; 32])[0..32]`.
    pub fn rekey(&mut self) -> Result<(), CryptoError> {
        let Some(key) = self.key else {
            return Err(CryptoError::InvalidState);
        };
        let cipher = ChaCha20Poly1305::new((&key).into());
        let nonce_bytes = make_chacha_nonce(u64::MAX);
        let out = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &[0u8; 32],
                    aad: &[],
                },
            )
            .map_err(|_| CryptoError::CryptographicFailure)?;
        let mut new_key = [0u8; 32];
        new_key.copy_from_slice(&out[..32]);
        if let Some(ref mut old) = self.key {
            old.zeroize();
        }
        self.key = Some(new_key);
        Ok(())
    }

    /// Encrypt `plaintext` with optional `ad` (associated data).
    ///
    /// When `use_extracted_nonce == true`, prepends the 4-byte big-endian nonce
    /// before `<ciphertext><tag16>` and caps nonce at `u32::MAX - 1`.
    pub fn encrypt_with_ad(&mut self, ad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let Some(key) = self.key else {
            return Ok(plaintext.to_vec());
        };

        let current_nonce = self.nonce;
        if self.use_extracted_nonce {
            if current_nonce >= u32::MAX as u64 {
                return Err(CryptoError::NonceExceeded);
            }
        } else if current_nonce == u64::MAX {
            return Err(CryptoError::NonceExceeded);
        }

        let chacha_nonce = make_chacha_nonce(current_nonce);
        let cipher = ChaCha20Poly1305::new((&key).into());
        let ct_and_tag = cipher
            .encrypt(
                Nonce::from_slice(&chacha_nonce),
                Payload {
                    msg: plaintext,
                    aad: ad,
                },
            )
            .map_err(|_| CryptoError::CryptographicFailure)?;

        self.nonce = current_nonce + 1;

        if self.use_extracted_nonce {
            let mut combined = Vec::with_capacity(TRANSPORT_NONCE_BYTES + ct_and_tag.len());
            combined.extend_from_slice(&(current_nonce as u32).to_be_bytes());
            combined.extend_from_slice(&ct_and_tag);
            Ok(combined)
        } else {
            Ok(ct_and_tag)
        }
    }

    /// Decrypt `ciphertext` with optional `ad` (associated data).
    ///
    /// In extracted-nonce transport mode, validates the 4-byte BE nonce against the
    /// 1024-packet sliding replay window, authenticates AEAD, and ONLY marks the nonce
    /// as seen after Poly1305 succeeds.
    pub fn decrypt_with_ad(
        &mut self,
        ad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let Some(key) = self.key else {
            return Ok(ciphertext.to_vec());
        };

        let (decryption_nonce, actual_ct) = if self.use_extracted_nonce {
            if ciphertext.len() < TRANSPORT_CIPHERTEXT_OVERHEAD {
                return Err(CryptoError::InvalidCiphertext);
            }
            let extracted = u32::from_be_bytes(ciphertext[..4].try_into().unwrap()) as u64;
            if !self.is_valid_nonce(extracted) {
                return Err(CryptoError::ReplayDetected);
            }
            (extracted, &ciphertext[TRANSPORT_NONCE_BYTES..])
        } else {
            if ciphertext.len() < POLY1305_TAG_BYTES {
                return Err(CryptoError::InvalidCiphertext);
            }
            if self.nonce == u64::MAX {
                return Err(CryptoError::NonceExceeded);
            }
            (self.nonce, ciphertext)
        };

        let chacha_nonce = make_chacha_nonce(decryption_nonce);
        let cipher = ChaCha20Poly1305::new((&key).into());
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&chacha_nonce),
                Payload {
                    msg: actual_ct,
                    aad: ad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;

        if self.use_extracted_nonce {
            self.mark_nonce_as_seen(decryption_nonce);
        }
        self.nonce = self.nonce.saturating_add(1);
        Ok(plaintext)
    }

    pub(crate) fn is_valid_nonce(&self, received: u64) -> bool {
        if self.highest_received_nonce >= REPLAY_WINDOW_SIZE
            && received <= self.highest_received_nonce - REPLAY_WINDOW_SIZE
        {
            return false;
        }
        if received > self.highest_received_nonce {
            return true;
        }
        let word_idx = ((received >> 6) & REPLAY_RING_MASK) as usize;
        let bit_mask = 1u64 << (received & 63);
        (self.replay_ring[word_idx] & bit_mask) == 0
    }

    pub(crate) fn mark_nonce_as_seen(&mut self, received: u64) {
        if received > self.highest_received_nonce {
            let old_word = self.highest_received_nonce >> 6;
            let new_word = received >> 6;
            let word_delta = new_word - old_word;
            if word_delta >= REPLAY_RING_WORDS as u64 {
                self.replay_ring = [0u64; REPLAY_RING_WORDS];
            } else if word_delta > 0 {
                for step in 1..=word_delta {
                    self.replay_ring[((old_word + step) & REPLAY_RING_MASK) as usize] = 0;
                }
            }
            self.highest_received_nonce = received;
            let slot = (new_word & REPLAY_RING_MASK) as usize;
            self.replay_ring[slot] |= 1u64 << (received & 63);
        } else {
            if self.highest_received_nonce >= REPLAY_WINDOW_SIZE
                && received <= self.highest_received_nonce - REPLAY_WINDOW_SIZE
            {
                return;
            }
            let slot = ((received >> 6) & REPLAY_RING_MASK) as usize;
            self.replay_ring[slot] |= 1u64 << (received & 63);
        }
    }
}

pub(crate) fn make_chacha_nonce(n: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[4..12].copy_from_slice(&n.to_le_bytes());
    out
}

#[cfg(test)]
mod replay_oracle_tests {
    use std::collections::HashSet;

    use proptest::prelude::*;

    use super::{NoiseCipherState, REPLAY_WINDOW_SIZE};

    /// Idealized mathematical RFC 6479 sliding-window reference oracle backed by `HashSet<u64>`.
    struct ReferenceReplayOracle {
        highest: Option<u64>,
        seen: HashSet<u64>,
    }

    impl ReferenceReplayOracle {
        fn new() -> Self {
            Self {
                highest: None,
                seen: HashSet::new(),
            }
        }

        fn is_valid(&self, received: u64) -> bool {
            if let Some(h) = self.highest {
                if h >= REPLAY_WINDOW_SIZE && received <= h - REPLAY_WINDOW_SIZE {
                    return false;
                }
            }
            !self.seen.contains(&received)
        }

        fn mark_seen(&mut self, received: u64) {
            if let Some(h) = self.highest {
                if h >= REPLAY_WINDOW_SIZE && received <= h - REPLAY_WINDOW_SIZE {
                    return;
                }
                if received > h {
                    self.highest = Some(received);
                }
            } else {
                self.highest = Some(received);
            }
            self.seen.insert(received);
        }
    }

    proptest! {
        #[test]
        fn differential_replay_ring_matches_ideal_hashset_oracle(
            start in 0u64..10_000,
            deltas in prop::collection::vec(-1200i64..2500i64, 1..250)
        ) {
            let mut cipher = NoiseCipherState::with_key([0u8; 32], true);
            let mut oracle = ReferenceReplayOracle::new();

            let mut cursor = start;
            for delta in deltas {
                let candidate = if delta >= 0 {
                    cursor.saturating_add(delta as u64)
                } else {
                    cursor.saturating_sub(delta.unsigned_abs())
                };
                cursor = candidate;

                let expected = oracle.is_valid(candidate);
                let actual = cipher.is_valid_nonce(candidate);
                prop_assert_eq!(actual, expected, "mismatch at nonce {}", candidate);

                if actual {
                    cipher.mark_nonce_as_seen(candidate);
                    oracle.mark_seen(candidate);
                    // Immediate replay must ALWAYS fail
                    prop_assert!(!cipher.is_valid_nonce(candidate));
                }
            }
        }
    }
}
