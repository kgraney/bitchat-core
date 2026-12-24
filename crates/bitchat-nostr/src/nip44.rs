use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::NostrError;
use crate::keys::{ecdh_xonly, random_bytes};

type HmacSha256 = Hmac<Sha256>;

pub const NIP44_VERSION: u8 = 2;
pub const MIN_PLAINTEXT_SIZE: usize = 1;
pub const MAX_PLAINTEXT_SIZE: usize = 65_535;
pub const MIN_PAYLOAD_LEN: usize = 99;
pub const MAX_PAYLOAD_LEN: usize = 65_603;
pub const MIN_BASE64_LEN: usize = 132;
pub const MAX_BASE64_LEN: usize = 87_472;

const NIP44_SALT: &[u8] = b"nip44-v2";

/// Derive the 32-byte NIP-44 v2 conversation key:
/// `HKDF-Extract(salt = "nip44-v2", ikm = secp256k1_ecdh_xonly(priv, peer_xonly_pub))`.
pub fn conversation_key(
    private_key: &[u8],
    peer_xonly_pubkey: &[u8],
) -> Result<[u8; 32], NostrError> {
    let mut shared_x = ecdh_xonly(private_key, peer_xonly_pubkey)?;
    let (prk, _) = Hkdf::<Sha256>::extract(Some(NIP44_SALT), &shared_x);
    shared_x.zeroize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    Ok(out)
}

/// NIP-44 v2 expanded per-message keys: `(chacha_key, chacha_nonce, hmac_key)`.
pub type MessageKeys = ([u8; 32], [u8; 12], [u8; 32]);

/// Expand `(conversation_key, nonce32)` into `(chacha_key[32], chacha_nonce[12], hmac_key[32])`.
pub fn message_keys(
    conversation_key: &[u8; 32],
    nonce: &[u8; 32],
) -> Result<MessageKeys, NostrError> {
    let hkdf =
        Hkdf::<Sha256>::from_prk(conversation_key).map_err(|_| NostrError::CryptographicFailure)?;
    let mut okm = [0u8; 76];
    hkdf.expand(nonce, &mut okm)
        .map_err(|_| NostrError::CryptographicFailure)?;

    let mut chacha_key = [0u8; 32];
    let mut chacha_nonce = [0u8; 12];
    let mut hmac_key = [0u8; 32];
    chacha_key.copy_from_slice(&okm[0..32]);
    chacha_nonce.copy_from_slice(&okm[32..44]);
    hmac_key.copy_from_slice(&okm[44..76]);
    okm.zeroize();
    Ok((chacha_key, chacha_nonce, hmac_key))
}

/// Exact NIP-44 v2 padded length formula (1..=65535 -> 32..=65536).
pub fn calc_padded_length(unpadded_len: usize) -> Result<usize, NostrError> {
    if !(MIN_PLAINTEXT_SIZE..=MAX_PLAINTEXT_SIZE).contains(&unpadded_len) {
        return Err(NostrError::InvalidPlaintextLength);
    }
    if unpadded_len <= 32 {
        return Ok(32);
    }
    let next_power = 1usize << ((usize::BITS - (unpadded_len - 1).leading_zeros()) as usize);
    let chunk = if next_power <= 256 {
        32
    } else {
        next_power / 8
    };
    Ok(chunk * (((unpadded_len - 1) / chunk) + 1))
}

pub fn pad(plaintext: &[u8]) -> Result<Vec<u8>, NostrError> {
    let len = plaintext.len();
    let padded_len = calc_padded_length(len)?;
    let mut out = vec![0u8; 2 + padded_len];
    out[0] = ((len >> 8) & 0xFF) as u8;
    out[1] = (len & 0xFF) as u8;
    out[2..2 + len].copy_from_slice(plaintext);
    Ok(out)
}

pub fn unpad(padded: &[u8]) -> Result<Vec<u8>, NostrError> {
    if padded.len() < 2 + 32 {
        return Err(NostrError::InvalidPadding);
    }
    let unpadded_len = ((padded[0] as usize) << 8) | (padded[1] as usize);
    if !(MIN_PLAINTEXT_SIZE..=MAX_PLAINTEXT_SIZE).contains(&unpadded_len) {
        return Err(NostrError::InvalidPadding);
    }
    let expected_padded_len = calc_padded_length(unpadded_len)?;
    if padded.len() != 2 + expected_padded_len {
        return Err(NostrError::InvalidPadding);
    }
    if padded[2 + unpadded_len..].iter().any(|&b| b != 0) {
        return Err(NostrError::InvalidPadding);
    }
    Ok(padded[2..2 + unpadded_len].to_vec())
}

fn hmac_aad(key: &[u8; 32], message: &[u8], aad: &[u8; 32]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts 32-byte key");
    mac.update(aad);
    mac.update(message);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Fast pre-check whether `payload` looks like a standard NIP-44 v2 Base64 payload.
pub fn is_likely_nip44_v2_payload(payload: &str) -> bool {
    let bytes = payload.as_bytes();
    if bytes.len() < MIN_BASE64_LEN || bytes.len() > MAX_BASE64_LEN {
        return false;
    }
    if bytes[0] == b'#' {
        return false;
    }
    // Version byte 0x02 encodes top 6 bits = 000000 -> first base64 char is 'A',
    // next 2 bits = 10 -> second base64 char is in 'g'..='v' (indices 32..=47).
    bytes[0] == b'A' && (b'g'..=b'v').contains(&bytes[1])
}

/// Encrypt UTF-8 plaintext with NIP-44 v2 using a fresh 32-byte CSPRNG nonce.
pub fn encrypt(plaintext: &str, conversation_key: &[u8; 32]) -> Result<String, NostrError> {
    let mut nonce = [0u8; 32];
    random_bytes(&mut nonce)?;
    encrypt_with_nonce(plaintext, conversation_key, &nonce)
}

/// Encrypt UTF-8 plaintext with NIP-44 v2 using an explicit 32-byte nonce (for golden vector testing).
pub fn encrypt_with_nonce(
    plaintext: &str,
    conversation_key: &[u8; 32],
    nonce: &[u8; 32],
) -> Result<String, NostrError> {
    let pt_bytes = plaintext.as_bytes();
    if !(MIN_PLAINTEXT_SIZE..=MAX_PLAINTEXT_SIZE).contains(&pt_bytes.len()) {
        return Err(NostrError::InvalidPlaintextLength);
    }

    let (mut chacha_key, mut chacha_nonce, mut hmac_key) = message_keys(conversation_key, nonce)?;
    let mut buf = pad(pt_bytes)?;

    let mut cipher = ChaCha20::new((&chacha_key).into(), (&chacha_nonce).into());
    cipher.apply_keystream(&mut buf);

    let mac = hmac_aad(&hmac_key, &buf, nonce);
    chacha_key.zeroize();
    chacha_nonce.zeroize();
    hmac_key.zeroize();

    let mut payload = Vec::with_capacity(1 + 32 + buf.len() + 32);
    payload.push(NIP44_VERSION);
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&buf);
    payload.extend_from_slice(&mac);

    Ok(BASE64_STANDARD.encode(&payload))
}

/// Decrypt a standard NIP-44 v2 Base64 payload to UTF-8 plaintext.
pub fn decrypt(payload: &str, conversation_key: &[u8; 32]) -> Result<String, NostrError> {
    if payload.is_empty() || payload.starts_with('#') {
        return Err(NostrError::InvalidCiphertext);
    }
    if !(MIN_BASE64_LEN..=MAX_BASE64_LEN).contains(&payload.len()) {
        return Err(NostrError::InvalidCiphertext);
    }
    let decoded = BASE64_STANDARD
        .decode(payload.as_bytes())
        .map_err(|_| NostrError::InvalidCiphertext)?;
    if !(MIN_PAYLOAD_LEN..=MAX_PAYLOAD_LEN).contains(&decoded.len()) {
        return Err(NostrError::InvalidCiphertext);
    }
    let version = decoded[0];
    if version != NIP44_VERSION {
        return Err(NostrError::UnsupportedNip44Version(version));
    }

    let nonce: [u8; 32] = decoded[1..33].try_into().unwrap();
    let ciphertext = &decoded[33..decoded.len() - 32];
    let mac_claimed: [u8; 32] = decoded[decoded.len() - 32..].try_into().unwrap();

    let (mut chacha_key, mut chacha_nonce, mut hmac_key) = message_keys(conversation_key, &nonce)?;
    let expected_mac = hmac_aad(&hmac_key, ciphertext, &nonce);
    hmac_key.zeroize();

    if !bool::from(expected_mac.ct_eq(&mac_claimed)) {
        chacha_key.zeroize();
        chacha_nonce.zeroize();
        return Err(NostrError::InvalidMac);
    }

    let mut padded = ciphertext.to_vec();
    let mut cipher = ChaCha20::new((&chacha_key).into(), (&chacha_nonce).into());
    cipher.apply_keystream(&mut padded);
    chacha_key.zeroize();
    chacha_nonce.zeroize();

    let unpadded = unpad(&padded);
    padded.zeroize();
    String::from_utf8(unpadded?).map_err(|_| NostrError::InvalidUtf8)
}

/// Default bounded capacity of the generation-fenced NIP-44 conversation-key LRU cache
/// (matches iOS `NostrProtocol.sharedKeyCacheLimit`).
pub const SHARED_KEY_CACHE_CAPACITY: usize = 256;

const SHARED_KEY_CACHE_DOMAIN: &[u8] = b"bitchat-nip44-shared-key-cache-v1";

fn shared_key_cache_slot(private_key: &[u8], peer_xonly_pubkey: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = Sha256::new();
    h.update(SHARED_KEY_CACHE_DOMAIN);
    h.update((private_key.len() as u32).to_be_bytes());
    h.update(private_key);
    h.update((peer_xonly_pubkey.len() as u32).to_be_bytes());
    h.update(peer_xonly_pubkey);
    h.finalize().into()
}

/// Cached NIP-44 conversation key entry that zeroizes its secret bytes on drop.
#[derive(Clone)]
struct CachedSharedKey {
    key: [u8; 32],
    last_used_seq: u64,
}

impl Drop for CachedSharedKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Bounded LRU cache of derived NIP-44 v2 conversation keys with panic-safe generation fencing
/// and zeroization on eviction, clear, and drop (matches iOS `NostrProtocol` shared-key cache).
pub struct SharedKeyCache {
    capacity: usize,
    generation: u64,
    next_seq: u64,
    entries: std::collections::HashMap<[u8; 32], CachedSharedKey>,
}

impl Default for SharedKeyCache {
    fn default() -> Self {
        Self::new(SHARED_KEY_CACHE_CAPACITY)
    }
}

impl Drop for SharedKeyCache {
    fn drop(&mut self) {
        self.clear();
    }
}

impl SharedKeyCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            generation: 0,
            next_seq: 0,
            entries: std::collections::HashMap::new(),
        }
    }

    /// Current cache generation; bumped on every `clear()` so in-flight off-lock ECDH derivations
    /// cannot repopulate keys wiped during panic mode.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a cached conversation key and refreshes its LRU recency stamp.
    pub fn get(&mut self, private_key: &[u8], peer_xonly_pubkey: &[u8]) -> Option<[u8; 32]> {
        let slot = shared_key_cache_slot(private_key, peer_xonly_pubkey);
        if let Some(entry) = self.entries.get_mut(&slot) {
            self.next_seq = self.next_seq.wrapping_add(1);
            entry.last_used_seq = self.next_seq;
            return Some(entry.key);
        }
        None
    }

    /// Inserts a derived conversation key ONLY if `expected_generation` still matches the cache's
    /// current generation (dropping stale derivations raced by a panic `clear()`).
    pub fn insert_if_generation(
        &mut self,
        expected_generation: u64,
        private_key: &[u8],
        peer_xonly_pubkey: &[u8],
        conversation_key: [u8; 32],
    ) -> bool {
        if expected_generation != self.generation {
            let mut key = conversation_key;
            key.zeroize();
            return false;
        }
        let slot = shared_key_cache_slot(private_key, peer_xonly_pubkey);
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        if let Some(existing) = self.entries.get_mut(&slot) {
            existing.key.zeroize();
            existing.key = conversation_key;
            existing.last_used_seq = seq;
            return true;
        }
        if self.entries.len() >= self.capacity {
            if let Some(lru_slot) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_seq)
                .map(|(k, _)| *k)
            {
                self.entries.remove(&lru_slot);
            }
        }
        self.entries.insert(
            slot,
            CachedSharedKey {
                key: conversation_key,
                last_used_seq: seq,
            },
        );
        true
    }

    /// Returns the cached conversation key or derives and caches it atomically.
    pub fn get_or_derive(
        &mut self,
        private_key: &[u8],
        peer_xonly_pubkey: &[u8],
    ) -> Result<[u8; 32], NostrError> {
        if let Some(key) = self.get(private_key, peer_xonly_pubkey) {
            return Ok(key);
        }
        let gen = self.generation;
        let derived = conversation_key(private_key, peer_xonly_pubkey)?;
        let _ = self.insert_if_generation(gen, private_key, peer_xonly_pubkey, derived);
        Ok(derived)
    }

    /// Zeroizes and removes all cached keys and increments the generation fence.
    pub fn clear(&mut self) {
        for entry in self.entries.values_mut() {
            entry.key.zeroize();
        }
        self.entries.clear();
        self.generation = self.generation.wrapping_add(1);
    }
}
