pub mod bech32;
pub mod embedded;
pub mod error;
pub mod event;
pub mod friend_invite;
pub mod geohash;
pub mod keys;
pub mod legacy_v2;
pub mod nip44;
pub mod pow;
pub mod protocol;
pub mod relays;

#[cfg(kani)]
mod kani_proofs;

pub use bech32::{
    decode as bech32_decode, decode_npub, decode_nsec, encode as bech32_encode, encode_npub,
    encode_nsec,
};
pub use embedded::{
    decode_embedded_bitchat, encode_ack_for_nostr, encode_ack_for_nostr_no_recipient,
    encode_pm_for_nostr, encode_pm_for_nostr_no_recipient, BITCHAT_EMBEDDED_PREFIX,
    EMBEDDED_DEFAULT_TTL,
};
pub use error::NostrError;
pub use event::{
    EventKind, NostrEvent, MAX_EVENT_TAGS, MAX_EVENT_TAG_VALUES, MAX_EVENT_TAG_VALUE_BYTES,
};
pub use friend_invite::{
    friend_invite_binding_digest, friend_invite_ed25519_binding_digest, friend_invite_sign_binding,
    friend_invite_verify_binding, friend_invite_verify_ed25519_binding, normalize_nostr_pubkey,
    parse_remote_media_strict_https, FavoriteControlMessage, FRIEND_INVITE_BINDING_DOMAIN,
    FRIEND_INVITE_ED25519_BINDING_DOMAIN,
};
pub use geohash::{
    decode_bounds as geohash_decode_bounds, decode_center as geohash_decode_center,
    encode as geohash_encode, is_valid_geohash, neighbors as geohash_neighbors, GeohashBounds,
    GeohashCenter,
};
pub use keys::{
    derive_xonly_public_key_bytes, derive_xonly_public_key_hex, ecdh_compressed_from_sec1,
    ecdh_compressed_with_parity, ecdh_xonly, generate_keypair, is_valid_private_key,
    is_valid_private_key_hex, sign_schnorr, sign_schnorr_with_aux, verify_schnorr, NostrKeypair,
};
pub use legacy_v2::{
    decrypt_legacy_v2, derive_legacy_v2_key, encrypt_legacy_v2, encrypt_legacy_v2_with_nonce,
    LEGACY_V2_PREFIX, MAX_PRIVATE_ENVELOPE_CIPHERTEXT_BYTES,
};
pub use nip44::{
    calc_padded_length as nip44_calc_padded_length, conversation_key as nip44_conversation_key,
    decrypt as nip44_decrypt, encrypt as nip44_encrypt,
    encrypt_with_nonce as nip44_encrypt_with_nonce, is_likely_nip44_v2_payload,
    message_keys as nip44_message_keys, pad as nip44_pad, unpad as nip44_unpad, NIP44_VERSION,
};
pub use pow::{
    calculate_difficulty as pow_calculate_difficulty,
    get_committed_difficulty as pow_committed_difficulty, has_nonce as pow_has_nonce,
    mine_event as pow_mine_event, validate_difficulty as pow_validate_difficulty,
};
pub use protocol::{
    create_dm_relay_list_event, create_ephemeral_geohash_event, create_geohash_presence_event,
    create_nip17_self_copy, create_private_message, create_private_message_with_options,
    decrypt_private_message, is_gift_wrap_addressed_to, parse_dm_relay_list,
    DecryptedPrivateMessage, EnvelopeFormat, LEGACY_V2_JITTER_SECONDS,
    NIP17_DEFAULT_MAX_PAST_SECONDS,
};
pub use relays::{
    default_dm_relays, normalize_relay_url, validate_remote_https_url, BUILT_IN_DM_RELAYS,
};
