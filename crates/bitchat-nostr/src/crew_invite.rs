//! Dual-signed Crew Invite URL / QR codec (`https://bitchat.free/crew#...`,
//! `bitchat://crew?...`) matching `bitchat-ios` `CrewInvite.swift`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroize;

use bitchat_wire::{is_valid_group_name, GROUP_ID_LENGTH};

use crate::bech32::decode as bech32_decode;
use crate::error::NostrError;
use crate::friend_invite::{
    decode_b64u_fixed, normalize_nostr_pubkey, parse_param_pairs, percent_encode_rfc3986,
    strip_invite_wrappers, FriendInvite,
};
use crate::keys::{derive_xonly_public_key_hex, sign_schnorr, verify_schnorr};

pub const CREW_INVITE_VERSION: &str = "1";
pub const CREW_INVITE_UNIVERSAL_HOST: &str = "bitchat.free";
pub const CREW_INVITE_PATH: &str = "/crew";
pub const CREW_INVITE_BINDING_DOMAIN: &[u8] = b"bitchat-crew-invite-v1";
pub const CREW_INVITE_ED25519_BINDING_DOMAIN: &[u8] = b"bitchat-crew-invite-ed25519-v1";
pub const CREW_INVITE_TOKEN_LENGTH: usize = 8;

/// SHA-256 digest signed by the inviter's secp256k1 Nostr key (BIP-340 Schnorr).
pub fn crew_invite_binding_digest(
    group_id: &[u8; GROUP_ID_LENGTH],
    group_name: &str,
    crew_mode_enabled: bool,
    inviter_noise_public_key: &[u8; 32],
    inviter_signing_public_key: &[u8; 32],
    invite_token: &[u8; CREW_INVITE_TOKEN_LENGTH],
) -> [u8; 32] {
    let name_hash: [u8; 32] = Sha256::digest(group_name.as_bytes()).into();
    let mut hasher = Sha256::new();
    hasher.update(CREW_INVITE_BINDING_DOMAIN);
    hasher.update(group_id);
    hasher.update(name_hash);
    hasher.update([u8::from(crew_mode_enabled)]);
    hasher.update(inviter_noise_public_key);
    hasher.update(inviter_signing_public_key);
    hasher.update(invite_token);
    hasher.finalize().into()
}

/// SHA-256 digest co-signed by the inviter's Ed25519 signing key over the 32-byte digest.
pub fn crew_invite_ed25519_binding_digest(
    group_id: &[u8; GROUP_ID_LENGTH],
    group_name: &str,
    crew_mode_enabled: bool,
    inviter_noise_public_key: &[u8; 32],
    inviter_signing_public_key: &[u8; 32],
    invite_token: &[u8; CREW_INVITE_TOKEN_LENGTH],
    inviter_nostr_npub: &str,
) -> Option<[u8; 32]> {
    let (hrp, xonly) = bech32_decode(&inviter_nostr_npub.trim().to_ascii_lowercase()).ok()?;
    if hrp != "npub" || xonly.len() != 32 {
        return None;
    }
    let name_hash: [u8; 32] = Sha256::digest(group_name.as_bytes()).into();
    let mut hasher = Sha256::new();
    hasher.update(CREW_INVITE_ED25519_BINDING_DOMAIN);
    hasher.update(group_id);
    hasher.update(name_hash);
    hasher.update([u8::from(crew_mode_enabled)]);
    hasher.update(inviter_noise_public_key);
    hasher.update(inviter_signing_public_key);
    hasher.update(invite_token);
    hasher.update(&xonly);
    Some(hasher.finalize().into())
}

pub fn crew_invite_sign_binding(
    nostr_private_key: &[u8; 32],
    group_id: &[u8; GROUP_ID_LENGTH],
    group_name: &str,
    crew_mode_enabled: bool,
    inviter_noise_public_key: &[u8; 32],
    inviter_signing_public_key: &[u8; 32],
    invite_token: &[u8; CREW_INVITE_TOKEN_LENGTH],
) -> Result<[u8; 64], NostrError> {
    let digest = crew_invite_binding_digest(
        group_id,
        group_name,
        crew_mode_enabled,
        inviter_noise_public_key,
        inviter_signing_public_key,
        invite_token,
    );
    sign_schnorr(nostr_private_key, &digest)
}

#[allow(clippy::too_many_arguments)]
pub fn crew_invite_sign_ed25519_binding(
    ed25519_signing_seed: &[u8; 32],
    group_id: &[u8; GROUP_ID_LENGTH],
    group_name: &str,
    crew_mode_enabled: bool,
    inviter_noise_public_key: &[u8; 32],
    inviter_signing_public_key: &[u8; 32],
    invite_token: &[u8; CREW_INVITE_TOKEN_LENGTH],
    inviter_nostr_npub: &str,
) -> Result<[u8; 64], NostrError> {
    let (_, canonical_npub) =
        normalize_nostr_pubkey(inviter_nostr_npub).ok_or(NostrError::InvalidPublicKey)?;
    let sk = SigningKey::from_bytes(ed25519_signing_seed);
    if sk.verifying_key().as_bytes() != inviter_signing_public_key {
        return Err(NostrError::InvalidPublicKey);
    }
    let digest = crew_invite_ed25519_binding_digest(
        group_id,
        group_name,
        crew_mode_enabled,
        inviter_noise_public_key,
        inviter_signing_public_key,
        invite_token,
        &canonical_npub,
    )
    .ok_or(NostrError::InvalidPublicKey)?;
    Ok(sk.sign(&digest).to_bytes())
}

#[allow(clippy::too_many_arguments)]
pub fn crew_invite_verify_binding(
    group_id: &[u8; GROUP_ID_LENGTH],
    group_name: &str,
    crew_mode_enabled: bool,
    inviter_noise_public_key: &[u8; 32],
    inviter_signing_public_key: &[u8; 32],
    invite_token: &[u8; CREW_INVITE_TOKEN_LENGTH],
    inviter_nostr_npub: &str,
    signature: &[u8; 64],
) -> bool {
    let Ok((hrp, xonly)) = bech32_decode(&inviter_nostr_npub.trim().to_ascii_lowercase()) else {
        return false;
    };
    if hrp != "npub" {
        return false;
    }
    let Ok(xonly_arr): Result<[u8; 32], _> = xonly.try_into() else {
        return false;
    };
    let digest = crew_invite_binding_digest(
        group_id,
        group_name,
        crew_mode_enabled,
        inviter_noise_public_key,
        inviter_signing_public_key,
        invite_token,
    );
    verify_schnorr(&xonly_arr, &digest, signature)
}

#[allow(clippy::too_many_arguments)]
pub fn crew_invite_verify_ed25519_binding(
    group_id: &[u8; GROUP_ID_LENGTH],
    group_name: &str,
    crew_mode_enabled: bool,
    inviter_noise_public_key: &[u8; 32],
    inviter_signing_public_key: &[u8; 32],
    invite_token: &[u8; CREW_INVITE_TOKEN_LENGTH],
    inviter_nostr_npub: &str,
    signature: &[u8; 64],
) -> bool {
    let Some(digest) = crew_invite_ed25519_binding_digest(
        group_id,
        group_name,
        crew_mode_enabled,
        inviter_noise_public_key,
        inviter_signing_public_key,
        invite_token,
        inviter_nostr_npub,
    ) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(inviter_signing_public_key) else {
        return false;
    };
    let sig = Ed25519Signature::from_bytes(signature);
    vk.verify(&digest, &sig).is_ok()
}

/// Cryptographically bound BitChat group/crew invite URL & QR payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrewInvite {
    pub version: String,
    pub group_id: [u8; GROUP_ID_LENGTH],
    pub group_name: String,
    pub crew_mode_enabled: bool,
    pub inviter_nickname: String,
    pub inviter_noise_public_key: [u8; 32],
    pub inviter_signing_public_key: [u8; 32],
    pub inviter_nostr_npub: String,
    pub inviter_nostr_pubkey_hex: String,
    pub invite_token: [u8; CREW_INVITE_TOKEN_LENGTH],
    pub binding_signature: [u8; 64],
    pub ed25519_binding_signature: Option<[u8; 64]>,
}

impl CrewInvite {
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        group_id: [u8; GROUP_ID_LENGTH],
        group_name: &str,
        crew_mode_enabled: bool,
        inviter_nickname: &str,
        inviter_noise_public_key: [u8; 32],
        inviter_signing_public_key: [u8; 32],
        invite_token: [u8; CREW_INVITE_TOKEN_LENGTH],
        inviter_nostr_private_key_hex: &str,
        ed25519_signing_seed: Option<&[u8; 32]>,
    ) -> Result<Self, NostrError> {
        let trimmed_name = group_name.trim();
        if !is_valid_group_name(trimmed_name) {
            return Err(NostrError::InvalidEvent("invalid crew invite group name"));
        }
        let priv_bytes = hex::decode(inviter_nostr_private_key_hex.trim().to_ascii_lowercase())
            .map_err(|_| NostrError::InvalidPrivateKey)?;
        let mut priv_arr: [u8; 32] = priv_bytes
            .try_into()
            .map_err(|_| NostrError::InvalidPrivateKey)?;
        let pub_hex = derive_xonly_public_key_hex(inviter_nostr_private_key_hex)?;
        let (_, inviter_nostr_npub) =
            normalize_nostr_pubkey(&pub_hex).ok_or(NostrError::InvalidPublicKey)?;

        let binding_res = crew_invite_sign_binding(
            &priv_arr,
            &group_id,
            trimmed_name,
            crew_mode_enabled,
            &inviter_noise_public_key,
            &inviter_signing_public_key,
            &invite_token,
        );
        priv_arr.zeroize();
        let binding_signature = binding_res?;

        let ed25519_binding_signature = match ed25519_signing_seed {
            Some(seed) => Some(crew_invite_sign_ed25519_binding(
                seed,
                &group_id,
                trimmed_name,
                crew_mode_enabled,
                &inviter_noise_public_key,
                &inviter_signing_public_key,
                &invite_token,
                &inviter_nostr_npub,
            )?),
            None => None,
        };

        Self::from_verified_parts(
            group_id,
            trimmed_name,
            crew_mode_enabled,
            inviter_nickname,
            inviter_noise_public_key,
            inviter_signing_public_key,
            &inviter_nostr_npub,
            invite_token,
            binding_signature,
            ed25519_binding_signature,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_verified_parts(
        group_id: [u8; GROUP_ID_LENGTH],
        group_name: &str,
        crew_mode_enabled: bool,
        inviter_nickname: &str,
        inviter_noise_public_key: [u8; 32],
        inviter_signing_public_key: [u8; 32],
        inviter_nostr_pubkey_or_npub: &str,
        invite_token: [u8; CREW_INVITE_TOKEN_LENGTH],
        binding_signature: [u8; 64],
        ed25519_binding_signature: Option<[u8; 64]>,
    ) -> Result<Self, NostrError> {
        let trimmed_name = group_name.trim();
        if !is_valid_group_name(trimmed_name) {
            return Err(NostrError::InvalidEvent("invalid crew invite group name"));
        }
        let (inviter_nostr_pubkey_hex, inviter_nostr_npub) =
            normalize_nostr_pubkey(inviter_nostr_pubkey_or_npub)
                .ok_or(NostrError::InvalidPublicKey)?;

        if !crew_invite_verify_binding(
            &group_id,
            trimmed_name,
            crew_mode_enabled,
            &inviter_noise_public_key,
            &inviter_signing_public_key,
            &invite_token,
            &inviter_nostr_npub,
            &binding_signature,
        ) {
            return Err(NostrError::InvalidSignature);
        }

        if let Some(ref ed_sig) = ed25519_binding_signature {
            if !crew_invite_verify_ed25519_binding(
                &group_id,
                trimmed_name,
                crew_mode_enabled,
                &inviter_noise_public_key,
                &inviter_signing_public_key,
                &invite_token,
                &inviter_nostr_npub,
                ed_sig,
            ) {
                return Err(NostrError::InvalidSignature);
            }
        }

        Ok(Self {
            version: CREW_INVITE_VERSION.to_string(),
            group_id,
            group_name: trimmed_name.to_string(),
            crew_mode_enabled,
            inviter_nickname: FriendInvite::sanitize_nickname(inviter_nickname),
            inviter_noise_public_key,
            inviter_signing_public_key,
            inviter_nostr_npub,
            inviter_nostr_pubkey_hex,
            invite_token,
            binding_signature,
            ed25519_binding_signature,
        })
    }

    pub fn to_universal_url(&self, use_fragment: bool) -> String {
        let sep = if use_fragment { '#' } else { '?' };
        format!(
            "https://{CREW_INVITE_UNIVERSAL_HOST}{CREW_INVITE_PATH}{sep}{}",
            self.encoded_params()
        )
    }

    pub fn to_deep_link_url(&self) -> String {
        format!("bitchat://crew?{}", self.encoded_params())
    }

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
            "v={}&g={}&gn={}&c={}&n={}&k={}&s={}&p={}&t={}&b={}",
            CREW_INVITE_VERSION,
            URL_SAFE_NO_PAD.encode(self.group_id),
            percent_encode_rfc3986(&self.group_name),
            if self.crew_mode_enabled { "1" } else { "0" },
            percent_encode_rfc3986(&self.inviter_nickname),
            URL_SAFE_NO_PAD.encode(self.inviter_noise_public_key),
            URL_SAFE_NO_PAD.encode(self.inviter_signing_public_key),
            self.inviter_nostr_npub,
            URL_SAFE_NO_PAD.encode(self.invite_token),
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
                if host != "crew" {
                    return None;
                }
                let path = parsed.path();
                if !path.is_empty() && path != "/" {
                    return None;
                }
            }
            "https" => {
                let host = parsed.host_str()?.to_ascii_lowercase();
                if host != CREW_INVITE_UNIVERSAL_HOST && host != "www.bitchat.free" {
                    return None;
                }
                let path = parsed.path().to_ascii_lowercase();
                if path != CREW_INVITE_PATH && path != "/crew/" {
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

        if get_param("v")? != CREW_INVITE_VERSION {
            return None;
        }
        let group_id = decode_b64u_fixed::<GROUP_ID_LENGTH>(get_param("g")?)?;
        let group_name = get_param("gn")?;
        let crew_mode_enabled = get_param("c") == Some("1");
        let inviter_nickname = get_param("n").unwrap_or("friend");
        let inviter_noise_public_key = decode_b64u_fixed::<32>(get_param("k")?)?;
        let inviter_signing_public_key = decode_b64u_fixed::<32>(get_param("s")?)?;
        let inviter_nostr_raw = get_param("p")?;
        let invite_token = decode_b64u_fixed::<CREW_INVITE_TOKEN_LENGTH>(get_param("t")?)?;
        let binding_signature = decode_b64u_fixed::<64>(get_param("b")?)?;
        let ed25519_binding_signature = match get_param("e") {
            Some(e_val) => Some(decode_b64u_fixed::<64>(e_val)?),
            None => None,
        };

        Self::from_verified_parts(
            group_id,
            group_name,
            crew_mode_enabled,
            inviter_nickname,
            inviter_noise_public_key,
            inviter_signing_public_key,
            inviter_nostr_raw,
            invite_token,
            binding_signature,
            ed25519_binding_signature,
        )
        .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_keypair;

    #[test]
    fn crew_invite_dual_signed_urls_share_text_and_tamper_rejection() {
        let nostr_kp = generate_keypair().unwrap();
        let ed_seed = [0x42u8; 32];
        let ed_sk = SigningKey::from_bytes(&ed_seed);
        let ed_pub = ed_sk.verifying_key().to_bytes();
        let noise_pub = [0x11u8; 32];
        let group_id = [0x99u8; 16];
        let token = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

        let invite = CrewInvite::create_signed(
            group_id,
            "Alpine Crew",
            true,
            "Alice",
            noise_pub,
            ed_pub,
            token,
            &nostr_kp.private_key_hex,
            Some(&ed_seed),
        )
        .unwrap();
        assert!(invite.ed25519_binding_signature.is_some());

        let frag_url = invite.to_universal_url(true);
        let query_url = invite.to_universal_url(false);
        let deep_url = invite.to_deep_link_url();
        assert!(frag_url.starts_with("https://bitchat.free/crew#v=1&"));
        assert!(query_url.starts_with("https://bitchat.free/crew?v=1&"));
        assert!(deep_url.starts_with("bitchat://crew?v=1&"));

        assert_eq!(CrewInvite::parse_from_text(&frag_url).unwrap(), invite);
        assert_eq!(CrewInvite::parse_from_text(&query_url).unwrap(), invite);
        assert_eq!(CrewInvite::parse_from_text(&deep_url).unwrap(), invite);

        // Stray anchor falls through to query params; pasted text strips wrappers & BiDi.
        let with_stray = format!("Join our crew: ({query_url}#join)!");
        assert_eq!(CrewInvite::parse_from_text(&with_stray).unwrap(), invite);

        // Cleartext http:// is rejected.
        let http_url = frag_url.replacen("https://", "http://", 1);
        assert!(CrewInvite::parse_from_text(&http_url).is_none());

        // Tampering with group name, crew flag, or Ed25519 co-signature fails closed.
        let tampered_name = frag_url.replace("Alpine%20Crew", "Evil%20Crew");
        assert!(CrewInvite::parse_from_text(&tampered_name).is_none());
        let tampered_flag = frag_url.replace("&c=1&", "&c=0&");
        assert!(CrewInvite::parse_from_text(&tampered_flag).is_none());
        let bad_ed = format!(
            "{}&e={}",
            frag_url.split("&e=").next().unwrap(),
            URL_SAFE_NO_PAD.encode([0xAAu8; 64])
        );
        assert!(CrewInvite::parse_from_text(&bad_ed).is_none());
    }
}
