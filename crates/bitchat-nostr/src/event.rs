use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::NostrError;
use crate::keys::{
    decode_hex_32, decode_hex_64, is_lowercase_hex, sign_schnorr, sign_schnorr_with_aux,
    verify_schnorr,
};

/// Bounds untrusted relay tag arrays to prevent allocation DoS on inbound events
/// (aligned with `bitchat-ios` `TransportConfig`).
pub const MAX_EVENT_TAGS: usize = 64;
pub const MAX_EVENT_TAG_VALUES: usize = 16;
pub const MAX_EVENT_TAG_VALUE_BYTES: usize = 1_024;
/// Maximum raw inbound Nostr event JSON payload size (256 KiB, matches iOS `nostrMaxInboundMessageBytes`).
pub const MAX_INBOUND_EVENT_JSON_BYTES: usize = 256 * 1024;

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Canonical Nostr event kinds used by BitChat.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    Metadata = 0,
    TextNote = 1,
    Deletion = 5,
    Reaction = 7,
    Seal = 13,
    DirectMessage = 14,
    GiftWrap = 1059,
    CourierDrop = 1401,
    DmRelayList = 10050,
    EphemeralEvent = 20000,
    GeohashPresence = 20001,
    BlossomAuth = 24242,
    HttpAuth = 27235,
}

impl EventKind {
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// NIP-01 Nostr Event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NostrEvent {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub id: String,
    pub pubkey: String,
    pub created_at: i64,
    pub kind: u32,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

impl NostrEvent {
    pub fn new(
        pubkey: impl Into<String>,
        created_at: i64,
        kind: u32,
        tags: Vec<Vec<String>>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            id: String::new(),
            pubkey: pubkey.into(),
            created_at,
            kind,
            tags,
            content: content.into(),
            sig: None,
        }
    }

    pub fn is_within_inbound_tag_limits(tags: &[Vec<String>]) -> bool {
        if tags.len() > MAX_EVENT_TAGS {
            return false;
        }
        for tag in tags {
            if tag.len() > MAX_EVENT_TAG_VALUES {
                return false;
            }
            if tag.iter().any(|v| v.len() > MAX_EVENT_TAG_VALUE_BYTES) {
                return false;
            }
        }
        true
    }

    /// Compute the canonical NIP-01 SHA-256 digest over `[0, pubkey, created_at, kind, tags, content]`.
    pub fn compute_event_id_bytes(&self) -> Result<[u8; 32], NostrError> {
        let canonical = serde_json::to_string(&(
            0u8,
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        ))
        .map_err(|e| NostrError::InvalidJson(e.to_string()))?;

        let digest = Sha256::digest(canonical.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    /// Compute the lowercase 64-char hex NIP-01 event ID.
    pub fn compute_event_id_hex(&self) -> Result<String, NostrError> {
        Ok(hex::encode(self.compute_event_id_bytes()?))
    }

    /// Return a copy with its canonical NIP-01 `id` populated and `sig` cleared (for unsigned NIP-17 rumors).
    pub fn with_computed_event_id(&self) -> Result<Self, NostrError> {
        let mut copy = self.clone();
        copy.id = self.compute_event_id_hex()?;
        copy.sig = None;
        Ok(copy)
    }

    /// Sign this event using a 32-byte secp256k1 private key (BIP-340 Schnorr).
    pub fn sign(&self, private_key: &[u8]) -> Result<Self, NostrError> {
        let id_bytes = self.compute_event_id_bytes()?;
        let sig_bytes = sign_schnorr(private_key, &id_bytes)?;
        let mut signed = self.clone();
        signed.id = hex::encode(id_bytes);
        signed.sig = Some(hex::encode(sig_bytes));
        Ok(signed)
    }

    /// Deterministic signing helper using explicit 32-byte auxiliary randomness (for tests).
    pub fn sign_with_aux(
        &self,
        private_key: &[u8],
        aux_rand: &[u8; 32],
    ) -> Result<Self, NostrError> {
        let id_bytes = self.compute_event_id_bytes()?;
        let sig_bytes = sign_schnorr_with_aux(private_key, &id_bytes, aux_rand)?;
        let mut signed = self.clone();
        signed.id = hex::encode(id_bytes);
        signed.sig = Some(hex::encode(sig_bytes));
        Ok(signed)
    }

    /// Strictly validate canonical lowercase hex (`id`, `pubkey`, `sig`), NIP-01 event ID digest,
    /// and BIP-340 Schnorr signature.
    pub fn verify_signature(&self) -> bool {
        let Some(sig_hex) = self.sig.as_deref() else {
            return false;
        };
        if self.id.len() != 64 || self.pubkey.len() != 64 || sig_hex.len() != 128 {
            return false;
        }
        if !is_lowercase_hex(&self.id)
            || !is_lowercase_hex(&self.pubkey)
            || !is_lowercase_hex(sig_hex)
        {
            return false;
        }
        let Ok(claimed_id) = decode_hex_32(&self.id, NostrError::InvalidHex) else {
            return false;
        };
        let Ok(pubkey_bytes) = decode_hex_32(&self.pubkey, NostrError::InvalidPublicKey) else {
            return false;
        };
        let Ok(sig_bytes) = decode_hex_64(sig_hex, NostrError::InvalidSignature) else {
            return false;
        };
        let Ok(actual_id) = self.compute_event_id_bytes() else {
            return false;
        };
        if actual_id != claimed_id {
            return false;
        }
        verify_schnorr(&pubkey_bytes, &actual_id, &sig_bytes)
    }

    pub fn to_json(&self) -> Result<String, NostrError> {
        serde_json::to_string(self).map_err(|e| NostrError::InvalidJson(e.to_string()))
    }

    pub fn from_json(json: &str) -> Result<Self, NostrError> {
        Self::from_json_with_max_bytes(json, MAX_INBOUND_EVENT_JSON_BYTES)
    }

    pub fn from_json_with_max_bytes(json: &str, max_bytes: usize) -> Result<Self, NostrError> {
        if json.len() > max_bytes {
            return Err(NostrError::InvalidEvent(
                "event JSON exceeds inbound byte limit",
            ));
        }
        let event: Self =
            serde_json::from_str(json).map_err(|e| NostrError::InvalidJson(e.to_string()))?;
        if !Self::is_within_inbound_tag_limits(&event.tags) {
            return Err(NostrError::InvalidEvent(
                "event tags exceed inbound safety limits",
            ));
        }
        Ok(event)
    }
}
