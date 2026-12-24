use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroize;

use crate::bech32::{decode as bech32_decode, encode as bech32_encode};
use crate::error::NostrError;
use crate::keys::{derive_xonly_public_key_hex, sign_schnorr, verify_schnorr};
use crate::relays::validate_remote_https_url;
use bitchat_wire::RemoteMediaDescriptor;

pub const FRIEND_INVITE_BINDING_DOMAIN: &[u8] = b"bitchat-invite-v1";
pub const FRIEND_INVITE_ED25519_BINDING_DOMAIN: &[u8] = b"bitchat-invite-ed25519-v1";
pub const FRIEND_INVITE_VERSION: &str = "1";
pub const FRIEND_INVITE_UNIVERSAL_HOST: &str = "bitchat.free";
pub const FRIEND_INVITE_PATH: &str = "/invite";
pub const FRIEND_INVITE_MAX_NICKNAME_CHARS: usize = 32;
pub const ROUTE_REFRESH_TOKEN: &str = "route-refresh-v1";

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
    if trimmed.len() >= 5 && trimmed.as_bytes()[..5].eq_ignore_ascii_case(b"npub1") {
        let (hrp, data) = bech32_decode(trimmed).ok()?;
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

/// Signs `friend_invite_ed25519_binding_digest` with the user's 32-byte Ed25519 signing seed.
pub fn friend_invite_sign_ed25519_binding(
    ed25519_signing_seed: &[u8; 32],
    noise_public_key: &[u8; 32],
    signing_public_key: &[u8; 32],
    nostr_npub: &str,
) -> Result<[u8; 64], NostrError> {
    let (_, canonical_npub) =
        normalize_nostr_pubkey(nostr_npub).ok_or(NostrError::InvalidPublicKey)?;
    let sk = SigningKey::from_bytes(ed25519_signing_seed);
    if sk.verifying_key().as_bytes() != signing_public_key {
        return Err(NostrError::InvalidPublicKey);
    }
    let digest =
        friend_invite_ed25519_binding_digest(noise_public_key, signing_public_key, &canonical_npub)
            .ok_or(NostrError::InvalidPublicKey)?;
    Ok(sk.sign(&digest).to_bytes())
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

/// Lenient Base64URL decoder matching iOS `Base64URLCoding`: accepts `-`/`_`, tolerates `+`/`/`,
/// and strips optional trailing `=` padding.
pub(crate) fn decode_b64u_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .ok()?;
    bytes.try_into().ok()
}

/// Checks whether `content` is a BitChat favorite control message (`[FAVORITED]`, `[FAVORITED]:...`,
/// `[UNFAVORITED]`, or `[UNFAVORITED]:...`) matching iOS `EmbeddedBitChatCodec.isFavoriteControlContent`.
pub fn is_favorite_control_content(content: &str) -> bool {
    let trimmed = content.trim();
    trimmed == FAVORITED_PREFIX
        || trimmed.starts_with("[FAVORITED]:")
        || trimmed == UNFAVORITED_PREFIX
        || trimmed.starts_with("[UNFAVORITED]:")
}

/// Encodes a cryptographically signed `[FAVORITED]:<npub>:<k>:<s_b64u>:<b_b64u>[:ed25519=<e_b64u>][:route-refresh-v1]`
/// payload after verifying all provided signatures.
///
/// - Without `ed25519_binding_signature` and `route_refresh == false`, the encoded payload is
///   exactly 250 UTF-8 bytes, fitting inside a legacy BLE `0x01` `PrivateMessagePacket` TLV.
/// - With `ed25519_binding_signature`, the payload is ~345 bytes and requires Nostr `0x02` extended
///   TLV or `NoisePayloadType::NostrRouteExchange (0x22)`.
pub fn encode_signed_favorite_control(
    nostr_npub: &str,
    noise_public_key: &[u8; 32],
    signing_public_key: &[u8; 32],
    binding_signature: &[u8; 64],
    ed25519_binding_signature: Option<&[u8; 64]>,
    route_refresh: bool,
) -> Result<String, NostrError> {
    let (_, canonical_npub) =
        normalize_nostr_pubkey(nostr_npub).ok_or(NostrError::InvalidPublicKey)?;
    if !friend_invite_verify_binding(
        noise_public_key,
        signing_public_key,
        &canonical_npub,
        binding_signature,
    ) {
        return Err(NostrError::InvalidSignature);
    }
    if let Some(ed_sig) = ed25519_binding_signature {
        if !friend_invite_verify_ed25519_binding(
            noise_public_key,
            signing_public_key,
            &canonical_npub,
            ed_sig,
        ) {
            return Err(NostrError::InvalidSignature);
        }
    }

    let mut out = format!(
        "{FAVORITED_PREFIX}:{}:{}:{}:{}",
        canonical_npub,
        URL_SAFE_NO_PAD.encode(noise_public_key),
        URL_SAFE_NO_PAD.encode(signing_public_key),
        URL_SAFE_NO_PAD.encode(binding_signature),
    );
    if let Some(ed_sig) = ed25519_binding_signature {
        out.push_str(":ed25519=");
        out.push_str(&URL_SAFE_NO_PAD.encode(ed_sig));
    }
    if route_refresh {
        out.push(':');
        out.push_str(ROUTE_REFRESH_TOKEN);
    }
    Ok(out)
}

/// Parsed `[FAVORITED]` / `[UNFAVORITED]` control message carried inside encrypted DMs or
/// `NoisePayloadType::NostrRouteExchange (0x22)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FavoriteControlMessage {
    pub is_favorite: bool,
    pub npub: Option<String>,
    pub noise_public_key: Option<[u8; 32]>,
    pub signing_public_key: Option<[u8; 32]>,
    pub binding_signature: Option<[u8; 64]>,
    pub ed25519_binding_signature: Option<[u8; 64]>,
    /// Raw first token after `[FAVORITED]:` / `[UNFAVORITED]:` (if non-empty), preserved so
    /// Nostr inbound admission can reject malformed/spoofed `npub` tokens fail-closed.
    pub raw_npub_token: Option<String>,
    /// True when the `:route-refresh-v1` extension token was present on a verified extended bundle.
    pub is_route_refresh: bool,
}

impl FavoriteControlMessage {
    pub fn encode(is_favorite: bool, npub: Option<&str>) -> String {
        let prefix = if is_favorite {
            FAVORITED_PREFIX
        } else {
            UNFAVORITED_PREFIX
        };
        match npub.map(str::trim).filter(|s| !s.is_empty()) {
            Some(value) => format!("{prefix}:{value}"),
            None => prefix.to_string(),
        }
    }

    pub fn has_verified_binding(&self) -> bool {
        self.npub.is_some()
            && self.noise_public_key.is_some()
            && self.signing_public_key.is_some()
            && self.binding_signature.is_some()
    }

    pub fn has_verified_ed25519_binding(&self) -> bool {
        self.has_verified_binding() && self.ed25519_binding_signature.is_some()
    }

    pub fn parse(content: &str) -> Option<Self> {
        let trimmed = content.trim();
        let (is_favorite, rest) = if let Some(r) = trimmed.strip_prefix(FAVORITED_PREFIX) {
            (true, r)
        } else {
            (false, trimmed.strip_prefix(UNFAVORITED_PREFIX)?)
        };

        // Strict prefix grammar matching iOS `EmbeddedBitChatCodec`: must be exact bare marker
        // or immediately followed by `:`. Never misclassify prose like `"[FAVORITED] hello"`.
        if rest.is_empty() {
            return Some(Self {
                is_favorite,
                npub: None,
                noise_public_key: None,
                signing_public_key: None,
                binding_signature: None,
                ed25519_binding_signature: None,
                raw_npub_token: None,
                is_route_refresh: false,
            });
        }
        let after_colon = rest.strip_prefix(':')?.trim();
        if after_colon.is_empty() {
            return Some(Self {
                is_favorite,
                npub: None,
                noise_public_key: None,
                signing_public_key: None,
                binding_signature: None,
                ed25519_binding_signature: None,
                raw_npub_token: None,
                is_route_refresh: false,
            });
        }

        let parts: Vec<&str> = after_colon.split(':').collect();
        let raw_npub_token = Some(parts[0].trim().to_string()).filter(|s| !s.is_empty());

        // Extended signed bundle is only valid on `[FAVORITED]:<npub>:<k>:<s>:<b>[:ed25519=<e>][:route-refresh-v1]`.
        if is_favorite && parts.len() >= 4 {
            if let Some(verified) = parse_extended_favorite_parts(&parts) {
                return Some(Self {
                    is_favorite: true,
                    npub: Some(verified.nostr_npub),
                    noise_public_key: Some(verified.noise_public_key),
                    signing_public_key: Some(verified.signing_public_key),
                    binding_signature: Some(verified.binding_signature),
                    ed25519_binding_signature: verified.ed25519_binding_signature,
                    raw_npub_token,
                    is_route_refresh: verified.is_route_refresh,
                });
            }
            // Extended bundle failed validation (malformed/forged Schnorr or duplicate/bad ed25519=):
            // return unverified marker with `npub = None` so callers never trust an invalid bundle.
            return Some(Self {
                is_favorite: true,
                npub: None,
                noise_public_key: None,
                signing_public_key: None,
                binding_signature: None,
                ed25519_binding_signature: None,
                raw_npub_token,
                is_route_refresh: false,
            });
        }

        // Legacy single-token form (`[FAVORITED]:<npub_or_hex>` or `[UNFAVORITED]:<npub_or_hex>`).
        let npub = if parts.len() == 1 {
            normalize_nostr_pubkey(after_colon).map(|(_, n)| n)
        } else {
            None
        };
        Some(Self {
            is_favorite,
            npub,
            noise_public_key: None,
            signing_public_key: None,
            binding_signature: None,
            ed25519_binding_signature: None,
            raw_npub_token,
            is_route_refresh: false,
        })
    }
}

struct VerifiedExtendedParts {
    nostr_npub: String,
    noise_public_key: [u8; 32],
    signing_public_key: [u8; 32],
    binding_signature: [u8; 64],
    ed25519_binding_signature: Option<[u8; 64]>,
    is_route_refresh: bool,
}

fn parse_extended_favorite_parts(parts: &[&str]) -> Option<VerifiedExtendedParts> {
    if parts.len() < 4 {
        return None;
    }
    let (_, nostr_npub) = normalize_nostr_pubkey(parts[0])?;
    let noise_public_key = decode_b64u_fixed::<32>(parts[1])?;
    let signing_public_key = decode_b64u_fixed::<32>(parts[2])?;
    let binding_signature = decode_b64u_fixed::<64>(parts[3])?;

    let mut ed25519_binding_signature: Option<[u8; 64]> = None;
    let mut is_route_refresh = false;
    for extra in &parts[4..] {
        let token = extra.trim();
        if let Some(val) = token.strip_prefix("ed25519=") {
            // Reject duplicate or malformed `ed25519=` tokens rather than silently downgrading.
            if ed25519_binding_signature.is_some() {
                return None;
            }
            ed25519_binding_signature = Some(decode_b64u_fixed::<64>(val)?);
        } else if token == ROUTE_REFRESH_TOKEN {
            is_route_refresh = true;
        }
    }

    if !friend_invite_verify_binding(
        &noise_public_key,
        &signing_public_key,
        &nostr_npub,
        &binding_signature,
    ) {
        return None;
    }
    if let Some(ref ed_sig) = ed25519_binding_signature {
        if !friend_invite_verify_ed25519_binding(
            &noise_public_key,
            &signing_public_key,
            &nostr_npub,
            ed_sig,
        ) {
            return None;
        }
    }

    Some(VerifiedExtendedParts {
        nostr_npub,
        noise_public_key,
        signing_public_key,
        binding_signature,
        ed25519_binding_signature,
        is_route_refresh,
    })
}

/// Cryptographically bound BitChat friend invite (QR code / universal link / deep link)
/// matching iOS `FriendInvite.swift`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendInvite {
    pub version: String,
    pub nickname: String,
    pub noise_public_key: [u8; 32],
    pub signing_public_key: [u8; 32],
    pub nostr_npub: String,
    pub nostr_pubkey_hex: String,
    pub binding_signature: [u8; 64],
    pub ed25519_binding_signature: Option<[u8; 64]>,
}

impl FriendInvite {
    /// Sanitize a friend invite nickname: trim whitespace, cap at 32 chars, fallback to `"friend"`.
    pub fn sanitize_nickname(raw: &str) -> String {
        let trimmed: String = raw
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(FRIEND_INVITE_MAX_NICKNAME_CHARS)
            .collect();
        let final_trimmed = trimmed.trim();
        if final_trimmed.is_empty() {
            "friend".to_string()
        } else {
            final_trimmed.to_string()
        }
    }

    /// Create and cryptographically sign a `FriendInvite` using the user's Nostr secret key
    /// and optional Ed25519 mesh signing seed.
    pub fn create_signed(
        nickname: &str,
        noise_public_key: [u8; 32],
        signing_public_key: [u8; 32],
        nostr_private_key_hex: &str,
        ed25519_signing_seed: Option<&[u8; 32]>,
    ) -> Result<Self, NostrError> {
        let priv_bytes = hex::decode(nostr_private_key_hex.trim().to_ascii_lowercase())
            .map_err(|_| NostrError::InvalidPrivateKey)?;
        let mut priv_arr: [u8; 32] = priv_bytes
            .try_into()
            .map_err(|_| NostrError::InvalidPrivateKey)?;
        let pub_hex = derive_xonly_public_key_hex(nostr_private_key_hex)?;
        let (_, nostr_npub) =
            normalize_nostr_pubkey(&pub_hex).ok_or(NostrError::InvalidPublicKey)?;

        let binding_res =
            friend_invite_sign_binding(&priv_arr, &noise_public_key, &signing_public_key);
        priv_arr.zeroize();
        let binding_signature = binding_res?;

        let ed25519_binding_signature = match ed25519_signing_seed {
            Some(seed) => Some(friend_invite_sign_ed25519_binding(
                seed,
                &noise_public_key,
                &signing_public_key,
                &nostr_npub,
            )?),
            None => None,
        };

        Self::from_verified_parts(
            nickname,
            noise_public_key,
            signing_public_key,
            &nostr_npub,
            binding_signature,
            ed25519_binding_signature,
        )
    }

    /// Construct a `FriendInvite` from pre-signed fields, verifying all cryptographic bindings.
    pub fn from_verified_parts(
        nickname: &str,
        noise_public_key: [u8; 32],
        signing_public_key: [u8; 32],
        nostr_pubkey_or_npub: &str,
        binding_signature: [u8; 64],
        ed25519_binding_signature: Option<[u8; 64]>,
    ) -> Result<Self, NostrError> {
        let (nostr_pubkey_hex, nostr_npub) =
            normalize_nostr_pubkey(nostr_pubkey_or_npub).ok_or(NostrError::InvalidPublicKey)?;
        if !friend_invite_verify_binding(
            &noise_public_key,
            &signing_public_key,
            &nostr_npub,
            &binding_signature,
        ) {
            return Err(NostrError::InvalidSignature);
        }
        if let Some(ref ed_sig) = ed25519_binding_signature {
            if !friend_invite_verify_ed25519_binding(
                &noise_public_key,
                &signing_public_key,
                &nostr_npub,
                ed_sig,
            ) {
                return Err(NostrError::InvalidSignature);
            }
        }
        Ok(Self {
            version: FRIEND_INVITE_VERSION.to_string(),
            nickname: Self::sanitize_nickname(nickname),
            noise_public_key,
            signing_public_key,
            nostr_npub,
            nostr_pubkey_hex,
            binding_signature,
            ed25519_binding_signature,
        })
    }

    /// Universal HTTPS share link:
    /// - `use_fragment = true` (default): `https://bitchat.free/invite#v=1&n=...` (keeps keys out of HTTP logs)
    /// - `use_fragment = false`: `https://bitchat.free/invite?v=1&n=...`
    pub fn to_universal_url(&self, use_fragment: bool) -> String {
        let sep = if use_fragment { '#' } else { '?' };
        format!(
            "https://{FRIEND_INVITE_UNIVERSAL_HOST}{FRIEND_INVITE_PATH}{sep}{}",
            self.encoded_params()
        )
    }

    /// Custom scheme deep link / QR code payload (`bitchat://invite?v=1&n=...`).
    pub fn to_deep_link_url(&self) -> String {
        format!("bitchat://invite?{}", self.encoded_params())
    }

    /// Encode this invite as a signed `[FAVORITED]:...` acceptance or route-exchange payload.
    pub fn to_favorite_acceptance_payload(
        &self,
        include_ed25519: bool,
        route_refresh: bool,
    ) -> Result<String, NostrError> {
        let ed = if include_ed25519 {
            self.ed25519_binding_signature.as_ref()
        } else {
            None
        };
        encode_signed_favorite_control(
            &self.nostr_npub,
            &self.noise_public_key,
            &self.signing_public_key,
            &self.binding_signature,
            ed,
            route_refresh,
        )
    }

    /// Parse a verified `FriendInvite` from a raw URL or pasted share message text.
    ///
    /// Strips surrounding whitespace, punctuation, and Unicode BiDi control characters,
    /// accepts `bitchat://invite` and `https://[www.]bitchat.free/invite[/]` (rejecting `http://`),
    /// prefers URL fragment parameters only when the fragment contains `b=`, and verifies all
    /// cryptographic bindings.
    pub fn parse_from_text(input: &str) -> Option<Self> {
        let cleaned_whole = strip_invite_wrappers(input);
        if let Some(invite) = Self::parse_url_str(&cleaned_whole) {
            return Some(invite);
        }
        for token in input.split_whitespace() {
            let cleaned = strip_invite_wrappers(token);
            if cleaned.is_empty() {
                continue;
            }
            if let Some(invite) = Self::parse_url_str(&cleaned) {
                return Some(invite);
            }
        }
        None
    }

    fn encoded_params(&self) -> String {
        let mut out = format!(
            "v={}&n={}&k={}&s={}&p={}&b={}",
            FRIEND_INVITE_VERSION,
            percent_encode_rfc3986(&self.nickname),
            URL_SAFE_NO_PAD.encode(self.noise_public_key),
            URL_SAFE_NO_PAD.encode(self.signing_public_key),
            self.nostr_npub,
            URL_SAFE_NO_PAD.encode(self.binding_signature),
        );
        if let Some(ref ed_sig) = self.ed25519_binding_signature {
            out.push_str("&e=");
            out.push_str(&URL_SAFE_NO_PAD.encode(ed_sig));
        }
        out
    }

    fn parse_url_str(raw: &str) -> Option<Self> {
        let parsed = Url::parse(raw).ok()?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        match scheme.as_str() {
            "bitchat" => {
                let host = parsed.host_str()?.to_ascii_lowercase();
                if host != "invite" {
                    return None;
                }
                let path = parsed.path();
                if !path.is_empty() && path != "/" {
                    return None;
                }
            }
            "https" => {
                let host = parsed.host_str()?.to_ascii_lowercase();
                if host != FRIEND_INVITE_UNIVERSAL_HOST && host != "www.bitchat.free" {
                    return None;
                }
                let path = parsed.path();
                if path != FRIEND_INVITE_PATH && path != "/invite/" {
                    return None;
                }
            }
            _ => return None,
        }

        let fragment_params = parsed.fragment().map(parse_param_pairs);
        let query_params = parsed.query().map(parse_param_pairs);

        // Fragment wins over query ONLY when the fragment contains the binding signature (`b`).
        let params = match (fragment_params, query_params) {
            (Some(fp), _) if fp.iter().any(|(k, _)| k == "b") => fp,
            (_, Some(qp)) => qp,
            (Some(fp), None) => fp,
            (None, None) => return None,
        };

        let get_param = |name: &str| -> Option<&str> {
            params
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };

        if let Some(v) = get_param("v") {
            if v != FRIEND_INVITE_VERSION {
                return None;
            }
        }
        let nickname = get_param("n").unwrap_or("friend");
        let noise_public_key = decode_b64u_fixed::<32>(get_param("k")?)?;
        let signing_public_key = decode_b64u_fixed::<32>(get_param("s")?)?;
        let nostr_raw = get_param("p")?;
        let binding_signature = decode_b64u_fixed::<64>(get_param("b")?)?;
        let ed25519_binding_signature = match get_param("e") {
            Some(e_val) => Some(decode_b64u_fixed::<64>(e_val)?),
            None => None,
        };

        Self::from_verified_parts(
            nickname,
            noise_public_key,
            signing_public_key,
            nostr_raw,
            binding_signature,
            ed25519_binding_signature,
        )
        .ok()
    }
}

fn is_bidi_or_wrapper(ch: char) -> bool {
    matches!(
        ch,
        '.' | ','
            | ';'
            | '!'
            | '?'
            | '('
            | ')'
            | '['
            | ']'
            | '<'
            | '>'
            | '"'
            | '\''
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    ) || ch.is_whitespace()
}

pub(crate) fn strip_invite_wrappers(s: &str) -> String {
    let trimmed = s.trim_matches(is_bidi_or_wrapper);
    // Also strip any interior Unicode BiDi isolates injected by locale formatters.
    trimmed
        .chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
        })
        .collect()
}

pub(crate) fn percent_encode_rfc3986(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper((b >> 4) & 0x0F));
            out.push(hex_upper(b & 0x0F));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}

fn percent_decode_rfc3986(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

pub(crate) fn parse_param_pairs(query: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let Some(key) = percent_decode_rfc3986(k) else {
            continue;
        };
        let Some(val) = percent_decode_rfc3986(v) else {
            continue;
        };
        // First value wins for duplicate parameter names (matches iOS `FriendInvite.swift`).
        if !out.iter().any(|(existing, _)| existing == &key) {
            out.push((key, val));
        }
    }
    out
}

/// Parses a `[bitchat-media:v1:...]` descriptor AND enforces public HTTPS SSRF URL validation
/// (matching iOS `EncryptedRemoteMedia.parseMarker`).
pub fn parse_remote_media_strict_https(content: &str) -> Option<RemoteMediaDescriptor> {
    let mut desc = RemoteMediaDescriptor::parse(content)?;
    // Hand out the URL that was validated, not text another parser might read differently.
    desc.url = validate_remote_https_url(&desc.url)?;
    Some(desc)
}
