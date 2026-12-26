//! Strict BIP-173 Nostr key normalization, canonical contact conversation IDs (`contact_<fp>`),
//! multi-transport alias folding, display-name resolution, and private-message arrival ordering.
//!
//! Unifies Android `ContactIdentityResolver.kt`, `ContactDirectory.kt`,
//! `ConversationAliasResolver.kt`, and `PrivateMessageArrivalOrder.kt` with iOS `PeerID.swift`.

use std::collections::{HashMap, HashSet};

use bitchat_wire::{public_key_fingerprint_hex, short_peer_id_hex};

use crate::bech32::{decode_npub, encode_npub};

pub const CONTACT_CONVERSATION_PREFIX: &str = "contact_";

pub fn is_mesh_peer_id(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.len() == 16 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn is_noise_key_hex(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn is_nostr_alias(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.starts_with("nostr_") || trimmed.starts_with("nostr:")
}

pub fn contact_conversation_id_for_noise_key(noise_public_key: &[u8]) -> Option<String> {
    if noise_public_key.len() != 32 {
        return None;
    }
    let fp = public_key_fingerprint_hex(noise_public_key);
    Some(format!("{CONTACT_CONVERSATION_PREFIX}{fp}"))
}

pub fn contact_conversation_id_for_fingerprint(fingerprint: &str) -> Option<String> {
    let clean = fingerprint.trim().to_ascii_lowercase();
    if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("{CONTACT_CONVERSATION_PREFIX}{clean}"))
    } else {
        None
    }
}

pub fn is_contact_conversation_id(value: &str) -> bool {
    fingerprint_from_contact_conversation_id(value).is_some()
}

pub fn fingerprint_from_contact_conversation_id(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let rest = trimmed.strip_prefix(CONTACT_CONVERSATION_PREFIX)?;
    if rest.len() == 64 && rest.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(rest.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn peer_id_for_noise_key_hex(noise_key_hex: &str) -> Option<String> {
    let trimmed = noise_key_hex.trim();
    if !is_noise_key_hex(trimmed) {
        return None;
    }
    let bytes = hex::decode(trimmed).ok()?;
    Some(short_peer_id_hex(&bytes))
}

/// Strict BIP-173 Nostr pubkey normalizer matching Android `ContactIdentityResolver`:
/// - Accepts lowercase or all-uppercase `npub1...` / `NPUB1...` (strictly rejects mixed case
///   and non-ASCII lookalikes such as Kelvin sign `U+212A`).
/// - Accepts 64-char ASCII hex (returns lowercase).
pub fn nostr_pubkey_hex_strict(value: &str) -> Option<String> {
    let clean = value.trim();
    if clean.is_empty() {
        return None;
    }
    if clean.len() >= 5 && clean.as_bytes()[..5].eq_ignore_ascii_case(b"npub1") {
        let decoded = decode_npub(clean).ok()?;
        return Some(hex::encode(decoded));
    }
    if is_noise_key_hex(clean) {
        return Some(clean.to_ascii_lowercase());
    }
    None
}

pub fn npub_from_hex(pubkey_hex: &str) -> Option<String> {
    let clean = pubkey_hex.trim();
    if !is_noise_key_hex(clean) {
        return None;
    }
    let bytes = hex::decode(clean).ok()?;
    let raw: [u8; 32] = bytes.try_into().ok()?;
    encode_npub(&raw).ok()
}

pub fn nostr_alias_for_pubkey(value: &str) -> Option<String> {
    let hex_key = nostr_pubkey_hex_strict(value)?;
    Some(format!("nostr_{}", &hex_key[..16]))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactFavoriteBinding {
    pub peer_noise_public_key: Vec<u8>,
    pub peer_nostr_public_key: Option<String>,
    pub peer_nickname: Option<String>,
    pub is_favorite: bool,
    pub they_favorited_us: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactLivePeer {
    pub peer_id: String,
    pub noise_public_key: Option<Vec<u8>>,
    pub nickname: Option<String>,
    pub is_connected: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ContactResolutionSnapshot {
    pub favorites: Vec<ContactFavoriteBinding>,
    pub live_peers: Vec<ContactLivePeer>,
    pub cached_noise_keys_by_peer_id: HashMap<String, Vec<u8>>,
    pub account_dm_pubkeys_by_alias: HashMap<String, String>,
    pub geohash_pubkeys_by_alias: HashMap<String, String>,
    pub cached_fingerprint_nicknames: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedContact {
    pub conversation_id: String,
    pub fingerprint: Option<String>,
    pub noise_public_key: Option<Vec<u8>>,
    pub live_mesh_peer_id: Option<String>,
    pub nostr_pubkey_hex: Option<String>,
    pub display_name: Option<String>,
    pub is_favorite: bool,
    pub they_favorited_us: bool,
    pub aliases: Vec<String>,
}

/// Picks the first non-blank display name that is not `"Unknown"` (case-insensitive).
pub fn resolve_contact_display_name(
    live_nickname: Option<&str>,
    favorite_nickname: Option<&str>,
    cached_fingerprint_nickname: Option<&str>,
) -> Option<String> {
    for candidate in [
        live_nickname,
        favorite_nickname,
        cached_fingerprint_nickname,
    ]
    .into_iter()
    .flatten()
    {
        let trimmed = candidate.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("unknown") {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn find_favorite_by_fingerprint<'a>(
    favorites: &'a [ContactFavoriteBinding],
    fingerprint: &str,
) -> Option<&'a ContactFavoriteBinding> {
    favorites.iter().find(|f| {
        f.peer_noise_public_key.len() == 32
            && public_key_fingerprint_hex(&f.peer_noise_public_key) == fingerprint
    })
}

fn find_favorite_by_short_peer_id<'a>(
    favorites: &'a [ContactFavoriteBinding],
    peer_id: &str,
) -> Option<&'a ContactFavoriteBinding> {
    favorites.iter().find(|f| {
        f.peer_noise_public_key.len() == 32
            && short_peer_id_hex(&f.peer_noise_public_key).eq_ignore_ascii_case(peer_id)
    })
}

fn find_favorite_by_nostr_hex<'a>(
    favorites: &'a [ContactFavoriteBinding],
    nostr_hex: &str,
) -> Option<&'a ContactFavoriteBinding> {
    favorites.iter().find(|f| {
        f.peer_nostr_public_key
            .as_deref()
            .and_then(nostr_pubkey_hex_strict)
            .is_some_and(|h| h == nostr_hex)
    })
}

/// Returns `(pubkey_hex, is_location_scoped_geohash_alias)`.
fn resolve_nostr_alias_pubkey(
    alias: &str,
    snap: &ContactResolutionSnapshot,
) -> Option<(String, bool)> {
    if let Some(pk) = snap.account_dm_pubkeys_by_alias.get(alias) {
        if let Some(norm) = nostr_pubkey_hex_strict(pk) {
            return Some((norm, false));
        }
    }
    if let Some(pk) = snap.geohash_pubkeys_by_alias.get(alias) {
        if let Some(norm) = nostr_pubkey_hex_strict(pk) {
            let is_geohash_scoped =
                nostr_alias_for_pubkey(&norm).is_none_or(|bare| !bare.eq_ignore_ascii_case(alias));
            return Some((norm, is_geohash_scoped));
        }
    }
    let prefix = alias
        .strip_prefix("nostr_")
        .or_else(|| alias.strip_prefix("nostr:"))
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if prefix.is_empty() {
        return None;
    }
    let mut matches: Vec<String> = Vec::new();
    for fav in &snap.favorites {
        if let Some(norm) = fav
            .peer_nostr_public_key
            .as_deref()
            .and_then(nostr_pubkey_hex_strict)
        {
            if norm.starts_with(&prefix) && !matches.contains(&norm) {
                matches.push(norm);
            }
        }
    }
    if matches.len() == 1 {
        matches.pop().map(|m| (m, false))
    } else {
        None
    }
}

/// Resolves any raw conversation key (canonical `contact_<fp>`, 64-hex Noise key, 16-hex mesh peer
/// ID, or `nostr_`/`nostr:` alias) into its canonical conversation ID, transport metadata,
/// display name, and full deduplicated alias list.
pub fn resolve_contact(raw: &str, snap: &ContactResolutionSnapshot) -> ResolvedContact {
    let value = raw.trim();

    let mut fingerprint: Option<String> = None;
    let mut noise_key: Option<Vec<u8>> = None;
    let mut live_peer: Option<&ContactLivePeer> = None;
    let mut favorite: Option<&ContactFavoriteBinding> = None;
    let mut nostr_hex: Option<String> = None;
    let mut is_geohash_scoped_alias = false;

    if let Some(fp) = fingerprint_from_contact_conversation_id(value) {
        fingerprint = Some(fp.clone());
        favorite = find_favorite_by_fingerprint(&snap.favorites, &fp);
        if let Some(fav) = favorite {
            if fav.peer_noise_public_key.len() == 32 {
                noise_key = Some(fav.peer_noise_public_key.clone());
            }
        }
    } else if is_noise_key_hex(value) {
        if let Ok(bytes) = hex::decode(value) {
            if bytes.len() == 32 {
                let fp = public_key_fingerprint_hex(&bytes);
                fingerprint = Some(fp.clone());
                noise_key = Some(bytes);
                favorite = find_favorite_by_fingerprint(&snap.favorites, &fp);
            }
        }
    } else if is_mesh_peer_id(value) {
        live_peer = snap
            .live_peers
            .iter()
            .find(|p| p.peer_id.eq_ignore_ascii_case(value));
        if let Some(lp) = live_peer {
            if let Some(ref nk) = lp.noise_public_key {
                if nk.len() == 32 {
                    noise_key = Some(nk.clone());
                }
            }
        }
        if noise_key.is_none() {
            if let Some(cached) = snap.cached_noise_keys_by_peer_id.get(value).or_else(|| {
                let lower = value.to_ascii_lowercase();
                snap.cached_noise_keys_by_peer_id.get(&lower)
            }) {
                if cached.len() == 32 {
                    noise_key = Some(cached.clone());
                }
            }
        }
        if noise_key.is_none() {
            if let Some(fav) = find_favorite_by_short_peer_id(&snap.favorites, value) {
                favorite = Some(fav);
                noise_key = Some(fav.peer_noise_public_key.clone());
            }
        }
        if let Some(ref nk) = noise_key {
            let fp = public_key_fingerprint_hex(nk);
            fingerprint = Some(fp.clone());
            if favorite.is_none() {
                favorite = find_favorite_by_fingerprint(&snap.favorites, &fp);
            }
        }
    } else if is_nostr_alias(value) {
        if let Some((nh, geo_scoped)) = resolve_nostr_alias_pubkey(value, snap) {
            is_geohash_scoped_alias = geo_scoped;
            nostr_hex = Some(nh.clone());
            // Never fold a location-scoped geohash DM alias (`nostr_<geodm_hash16>`) into a
            // favorite's Account/Mesh `contact_<fp>` thread.
            if !geo_scoped {
                if let Some(fav) = find_favorite_by_nostr_hex(&snap.favorites, &nh) {
                    favorite = Some(fav);
                    if fav.peer_noise_public_key.len() == 32 {
                        let fp = public_key_fingerprint_hex(&fav.peer_noise_public_key);
                        fingerprint = Some(fp);
                        noise_key = Some(fav.peer_noise_public_key.clone());
                    }
                }
            }
        }
    }

    if live_peer.is_none() {
        if let Some(ref fp) = fingerprint {
            live_peer = snap.live_peers.iter().find(|p| {
                p.noise_public_key
                    .as_deref()
                    .is_some_and(|nk| nk.len() == 32 && public_key_fingerprint_hex(nk) == *fp)
            });
            if live_peer.is_none() {
                if let Some(ref nk) = noise_key {
                    let short = short_peer_id_hex(nk);
                    live_peer = snap
                        .live_peers
                        .iter()
                        .find(|p| p.peer_id.eq_ignore_ascii_case(&short));
                }
            }
        }
    }
    if noise_key.is_none() {
        if let Some(lp) = live_peer {
            if let Some(ref nk) = lp.noise_public_key {
                if nk.len() == 32 {
                    noise_key = Some(nk.clone());
                }
            }
        }
    }
    if nostr_hex.is_none() {
        nostr_hex = favorite
            .and_then(|f| f.peer_nostr_public_key.as_deref())
            .and_then(nostr_pubkey_hex_strict);
    }

    let conversation_id = fingerprint
        .as_deref()
        .and_then(contact_conversation_id_for_fingerprint)
        .unwrap_or_else(|| value.to_string());

    let cached_nick = fingerprint
        .as_deref()
        .and_then(|fp| snap.cached_fingerprint_nicknames.get(fp))
        .map(String::as_str);
    let display_name = resolve_contact_display_name(
        live_peer.and_then(|p| p.nickname.as_deref()),
        favorite.and_then(|f| f.peer_nickname.as_deref()),
        cached_nick,
    );

    let mut aliases = Vec::new();
    let mut push_unique = |candidate: String| {
        if !candidate.is_empty() && !aliases.contains(&candidate) {
            aliases.push(candidate);
        }
    };
    push_unique(value.to_string());
    push_unique(conversation_id.clone());
    if let Some(lp) = live_peer {
        push_unique(lp.peer_id.clone());
    }
    if let Some(ref nk) = noise_key {
        push_unique(hex::encode(nk));
        push_unique(short_peer_id_hex(nk));
    }
    if !is_geohash_scoped_alias {
        if let Some(ref nh) = nostr_hex {
            if let Some(alias) = nostr_alias_for_pubkey(nh) {
                push_unique(alias);
            }
        }
    }

    ResolvedContact {
        conversation_id,
        fingerprint,
        noise_public_key: noise_key,
        live_mesh_peer_id: live_peer.map(|p| p.peer_id.clone()),
        nostr_pubkey_hex: nostr_hex,
        display_name,
        is_favorite: favorite.is_some_and(|f| f.is_favorite),
        they_favorited_us: favorite.is_some_and(|f| f.they_favorited_us),
        aliases,
    }
}

/// Pure canonical conversation ID lookup matching `ContactDirectory.canonicalConversationId`.
pub fn canonical_conversation_id(raw: &str, snap: &ContactResolutionSnapshot) -> String {
    resolve_contact(raw, snap).conversation_id
}

/// Deduplicates `message_ids` preserving first occurrence, then sorts by `sequences` ONLY when
/// `len >= 2` and every deduplicated message has a recorded arrival sequence (matching Android
/// `PrivateMessageArrivalOrder`).
pub fn order_private_message_ids_by_arrival(
    message_ids: &[String],
    sequences: &HashMap<String, u64>,
) -> Vec<String> {
    let mut deduped: Vec<String> = Vec::with_capacity(message_ids.len());
    let mut seen: HashSet<&str> = HashSet::with_capacity(message_ids.len());
    for id in message_ids {
        if seen.insert(id.as_str()) {
            deduped.push(id.clone());
        }
    }
    if deduped.len() >= 2 && deduped.iter().all(|id| sequences.contains_key(id)) {
        bitchat_wire::compact_sort_unstable_by(&mut deduped, |a, b| {
            sequences[a].cmp(&sequences[b]).then_with(|| a.cmp(b))
        });
    }
    deduped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::generate_keypair;

    #[test]
    fn strict_npub_accepts_lower_or_upper_and_rejects_mixed_case_and_kelvin() {
        let kp = generate_keypair().unwrap();
        let npub_lower = npub_from_hex(&kp.public_key_hex).unwrap();
        let npub_upper = npub_lower.to_ascii_uppercase();
        assert_eq!(
            nostr_pubkey_hex_strict(&npub_lower),
            Some(kp.public_key_hex.clone())
        );
        assert_eq!(
            nostr_pubkey_hex_strict(&npub_upper),
            Some(kp.public_key_hex.clone())
        );

        // Mixed-case BIP-173 must be rejected.
        let mut mixed = npub_lower.clone();
        mixed.replace_range(0..4, "NPUB");
        assert_eq!(nostr_pubkey_hex_strict(&mixed), None);

        // Non-ASCII Kelvin sign U+212A must NOT be folded to 'k'.
        let kelvin = npub_lower.replacen('k', "\u{212A}", 1);
        if kelvin != npub_lower {
            assert_eq!(nostr_pubkey_hex_strict(&kelvin), None);
        }
    }

    #[test]
    fn canonical_contact_resolution_folds_mesh_noise_and_nostr_aliases() {
        let noise_pk = vec![0x42u8; 32];
        let nostr_kp = generate_keypair().unwrap();
        let fp = public_key_fingerprint_hex(&noise_pk);
        let short_id = short_peer_id_hex(&noise_pk);
        let expected_cid = format!("contact_{fp}");
        let nostr_alias = format!("nostr_{}", &nostr_kp.public_key_hex[..16]);

        let snap = ContactResolutionSnapshot {
            favorites: vec![ContactFavoriteBinding {
                peer_noise_public_key: noise_pk.clone(),
                peer_nostr_public_key: Some(npub_from_hex(&nostr_kp.public_key_hex).unwrap()),
                peer_nickname: Some("Alice".into()),
                is_favorite: true,
                they_favorited_us: true,
            }],
            live_peers: vec![ContactLivePeer {
                peer_id: short_id.clone(),
                noise_public_key: Some(noise_pk.clone()),
                nickname: Some("AliceLive".into()),
                is_connected: true,
            }],
            ..Default::default()
        };

        assert_eq!(canonical_conversation_id(&short_id, &snap), expected_cid);
        assert_eq!(
            canonical_conversation_id(&hex::encode(&noise_pk), &snap),
            expected_cid
        );
        assert_eq!(canonical_conversation_id(&nostr_alias, &snap), expected_cid);
        let resolved = resolve_contact(&nostr_alias, &snap);
        assert_eq!(resolved.display_name.as_deref(), Some("AliceLive"));
        assert!(resolved.aliases.contains(&short_id));
        assert!(resolved.aliases.contains(&nostr_alias));
        assert!(resolved.aliases.contains(&expected_cid));
    }

    #[test]
    fn ambiguous_nostr_prefix_never_folds_wrong_contact() {
        let pk1 = vec![0x11u8; 32];
        let pk2 = vec![0x22u8; 32];
        let shared_prefix = "abcd1234";
        let snap = ContactResolutionSnapshot {
            favorites: vec![
                ContactFavoriteBinding {
                    peer_noise_public_key: pk1,
                    peer_nostr_public_key: Some(format!("{shared_prefix}{}", "1".repeat(56))),
                    peer_nickname: Some("One".into()),
                    is_favorite: true,
                    they_favorited_us: false,
                },
                ContactFavoriteBinding {
                    peer_noise_public_key: pk2,
                    peer_nostr_public_key: Some(format!("{shared_prefix}{}", "2".repeat(56))),
                    peer_nickname: Some("Two".into()),
                    is_favorite: true,
                    they_favorited_us: false,
                },
            ],
            ..Default::default()
        };
        assert_eq!(
            canonical_conversation_id(&format!("nostr_{shared_prefix}"), &snap),
            format!("nostr_{shared_prefix}")
        );
    }

    #[test]
    fn arrival_ordering_sorts_only_when_complete_and_deduplicates_first() {
        let ids = vec!["b".into(), "a".into(), "b".into()];
        let mut seqs = HashMap::new();
        seqs.insert("a".into(), 1);
        seqs.insert("b".into(), 2);
        assert_eq!(
            order_private_message_ids_by_arrival(&ids, &seqs),
            vec!["a", "b"]
        );

        seqs.remove("a");
        assert_eq!(
            order_private_message_ids_by_arrival(&ids, &seqs),
            vec!["b", "a"]
        );
    }
}
