use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature as Ed25519Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::bech32::{decode as bech32_decode, encode as bech32_encode};
use crate::error::NostrError;
use crate::keys::{sign_schnorr, verify_schnorr};
use crate::relays::validate_remote_https_url;
use bitchat_wire::RemoteMediaDescriptor;

pub const FRIEND_INVITE_BINDING_DOMAIN: &[u8] = b"bitchat-invite-v1";
pub const FRIEND_INVITE_ED25519_BINDING_DOMAIN: &[u8] = b"bitchat-invite-ed25519-v1";

const FAVORITED_PREFIX: &str = "[FAVORITED]";
const UNFAVORITED_PREFIX: &str = "[UNFAVORITED]";

/// Normalizes a Nostr public key (64-char hex or `npub1...`) to `(pubkey_hex, npub)`.
pub fn normalize_nostr_pubkey(input: &str) -> Option<(String, String)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.len() == 64 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        let raw = hex::decode(&lower).ok()?;
        if raw.len() != 32 {
            return None;
        }
        let npub = bech32_encode("npub", &raw).ok()?;
        return Some((lower, npub));
    }
    if lower.starts_with("npub1") {
        let (hrp, data) = bech32_decode(&lower).ok()?;
        if hrp != "npub" || data.len() != 32 {
            return None;
        }
        let hex_str = hex::encode(&data);
        let npub = bech32_encode("npub", &data).ok()?;
        return Some((hex_str, npub));
    }
    None
}

/// SHA-256 digest signed by the invitee's Nostr secp256k1 key (BIP-340 Schnorr)
/// to bind `(noise_public_key, signing_public_key)` to their `npub`.
pub fn friend_invite_binding_digest(
    noise_public_key: &[u8; 32],
    signing_public_key: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(FRIEND_INVITE_BINDING_DOMAIN);
    hasher.update(noise_public_key);
    hasher.update(signing_public_key);
    hasher.finalize().into()
}

/// SHA-256 digest co-signed by the invitee's Ed25519 mesh signing key to prove
/// bidirectional binding to `nostr_npub`, `noise_public_key`, and `signing_public_key`.
pub fn friend_invite_ed25519_binding_digest(
    noise_public_key: &[u8; 32],
    signing_public_key: &[u8; 32],
    nostr_npub: &str,
) -> Option<[u8; 32]> {
    let (hrp, xonly) = bech32_decode(&nostr_npub.trim().to_ascii_lowercase()).ok()?;
    if hrp != "npub" || xonly.len() != 32 {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(FRIEND_INVITE_ED25519_BINDING_DOMAIN);
    hasher.update(noise_public_key);
    hasher.update(signing_public_key);
    hasher.update(&xonly);
    Some(hasher.finalize().into())
}

/// Signs `friend_invite_binding_digest` with the user's 32-byte Nostr secp256k1 secret key (BIP-340 Schnorr).
pub fn friend_invite_sign_binding(
    nostr_private_key: &[u8; 32],
    noise_public_key: &[u8; 32],
    signing_public_key: &[u8; 32],
) -> Result<[u8; 64], NostrError> {
    let digest = friend_invite_binding_digest(noise_public_key, signing_public_key);
    sign_schnorr(nostr_private_key, &digest)
}

/// Verifies a 64-byte BIP-340 Schnorr binding signature by `nostr_npub` over `(noise_pk, signing_pk)`.
pub fn friend_invite_verify_binding(
    noise_public_key: &[u8; 32],
    signing_public_key: &[u8; 32],
    nostr_npub: &str,
    signature: &[u8; 64],
) -> bool {
    let Ok((hrp, xonly)) = bech32_decode(&nostr_npub.trim().to_ascii_lowercase()) else {
        return false;
    };
    if hrp != "npub" {
        return false;
    }
    let Ok(xonly_arr): Result<[u8; 32], _> = xonly.try_into() else {
        return false;
    };
    let digest = friend_invite_binding_digest(noise_public_key, signing_public_key);
    verify_schnorr(&xonly_arr, &digest, signature)
}

/// Verifies a 64-byte Ed25519 co-signature by `signing_public_key` over `ed25519_binding_digest`.
pub fn friend_invite_verify_ed25519_binding(
    noise_public_key: &[u8; 32],
    signing_public_key: &[u8; 32],
    nostr_npub: &str,
    signature: &[u8; 64],
) -> bool {
    let Some(digest) =
        friend_invite_ed25519_binding_digest(noise_public_key, signing_public_key, nostr_npub)
    else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(signing_public_key) else {
        return false;
    };
    let sig = Ed25519Signature::from_bytes(signature);
    vk.verify(&digest, &sig).is_ok()
}

/// Parsed `[FAVORITED]:...` / `[UNFAVORITED]:...` control message carried inside encrypted DMs.
///
/// Supports both legacy `[FAVORITED]:<npub>` / `[UNFAVORITED]:<npub>` and iOS extended
/// cross-key-bound `[FAVORITED]:<npub>:<noise_b64u>:<sign_b64u>:<schnorr_b64u>[:ed25519=<ed_b64u>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FavoriteControlMessage {
    pub is_favorite: bool,
    pub npub: Option<String>,
    pub noise_public_key: Option<[u8; 32]>,
    pub signing_public_key: Option<[u8; 32]>,
    pub binding_signature: Option<[u8; 64]>,
    pub ed25519_binding_signature: Option<[u8; 64]>,
}

fn decode_b64u_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    let bytes = URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .ok()?;
    bytes.try_into().ok()
}

impl FavoriteControlMessage {
    pub fn encode(is_favorite: bool, npub: Option<&str>) -> String {
        let prefix = if is_favorite {
            FAVORITED_PREFIX
        } else {
            UNFAVORITED_PREFIX
        };
        format!("{prefix}:{}", npub.unwrap_or(""))
    }

    pub fn parse(content: &str) -> Option<Self> {
        let trimmed = content.trim();
        let (is_favorite, rest) = if let Some(r) = trimmed.strip_prefix(FAVORITED_PREFIX) {
            (true, r)
        } else {
            (false, trimmed.strip_prefix(UNFAVORITED_PREFIX)?)
        };

        let after_colon = match rest.strip_prefix(':') {
            Some(s) => s.trim(),
            None => "",
        };

        if after_colon.is_empty() {
            return Some(Self {
                is_favorite,
                npub: None,
                noise_public_key: None,
                signing_public_key: None,
                binding_signature: None,
                ed25519_binding_signature: None,
            });
        }

        // Check extended colon-separated form (`<npub>:<noise>:<sign>:<sig>[:ed25519=<edSig>]`)
        let parts: Vec<&str> = after_colon.split(':').collect();
        if parts.len() >= 4 {
            let npub = normalize_nostr_pubkey(parts[0]).map(|(_, n)| n);
            let noise_pk = decode_b64u_fixed::<32>(parts[1]);
            let sign_pk = decode_b64u_fixed::<32>(parts[2]);
            let binding_sig = decode_b64u_fixed::<64>(parts[3]);
            let mut ed_sig = None;
            for extra in &parts[4..] {
                if let Some(val) = extra.strip_prefix("ed25519=") {
                    ed_sig = decode_b64u_fixed::<64>(val);
                }
            }
            if let (Some(ref n), Some(ref nk), Some(ref sk), Some(ref bs)) =
                (&npub, &noise_pk, &sign_pk, &binding_sig)
            {
                if friend_invite_verify_binding(nk, sk, n, bs) {
                    let verified_ed = ed_sig.filter(|es| {
                        friend_invite_verify_ed25519_binding(nk, sk, n, es)
                    });
                    return Some(Self {
                        is_favorite,
                        npub,
                        noise_public_key: noise_pk,
                        signing_public_key: sign_pk,
                        binding_signature: binding_sig,
                        ed25519_binding_signature: verified_ed,
                    });
                }
            }
        }

        // Legacy single-token form (`[FAVORITED]:<npub_or_hex>`).
        let npub = normalize_nostr_pubkey(after_colon).map(|(_, n)| n);
        Some(Self {
            is_favorite,
            npub,
            noise_public_key: None,
            signing_public_key: None,
            binding_signature: None,
            ed25519_binding_signature: None,
        })
    }
}

/// Parses a `[bitchat-media:v1:...]` descriptor AND enforces public HTTPS SSRF URL validation
/// (matching iOS `EncryptedRemoteMedia.parseMarker`).
pub fn parse_remote_media_strict_https(content: &str) -> Option<RemoteMediaDescriptor> {
    let desc = RemoteMediaDescriptor::parse(content)?;
    validate_remote_https_url(&desc.url)?;
    Some(desc)
}
