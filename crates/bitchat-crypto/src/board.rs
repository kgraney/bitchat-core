//! Ed25519 signing and verification helpers for `MessageType::BoardPost` (`0x23`)
//! notices and tombstones (`"bitchat-board-v1"` / `"bitchat-board-del-v1"`).

use bitchat_wire::{BoardPostPacket, BoardTombstonePacket, BoardWire, BOARD_POST_ID_LEN};

use crate::error::CryptoError;
use crate::keys::{ed25519_derive_public_key, ed25519_sign, ed25519_verify};

/// Constructs and Ed25519-signs a `BoardPostPacket` under `"bitchat-board-v1"`.
#[allow(clippy::too_many_arguments)]
pub fn sign_board_post(
    post_id: [u8; BOARD_POST_ID_LEN],
    geohash: String,
    content: String,
    author_nickname: String,
    created_at_ms: u64,
    expires_at_ms: u64,
    flags: u8,
    signing_private_key: &[u8],
) -> Result<BoardPostPacket, CryptoError> {
    let author_signing_key = ed25519_derive_public_key(signing_private_key)?;
    let preimage = BoardPostPacket::signing_bytes_for(
        &post_id,
        &geohash,
        &content,
        &author_signing_key,
        &author_nickname,
        created_at_ms,
        expires_at_ms,
        flags,
    );
    let signature = ed25519_sign(signing_private_key, &preimage)?;
    let post = BoardPostPacket {
        post_id,
        geohash,
        content,
        author_signing_key,
        author_nickname,
        created_at_ms,
        expires_at_ms,
        flags,
        signature,
    };
    post.validate_fields()
        .map_err(|_| CryptoError::InvalidState)?;
    Ok(post)
}

/// Verifies a `BoardPostPacket`'s structural bounds and Ed25519 signature.
pub fn verify_board_post(post: &BoardPostPacket) -> bool {
    if post.validate_fields().is_err() {
        return false;
    }
    let preimage = post.signing_bytes();
    ed25519_verify(&post.author_signing_key, &preimage, &post.signature)
}

/// Constructs and Ed25519-signs a `BoardTombstonePacket` under `"bitchat-board-del-v1"`.
pub fn sign_board_tombstone(
    post_id: [u8; BOARD_POST_ID_LEN],
    deleted_at_ms: u64,
    signing_private_key: &[u8],
) -> Result<BoardTombstonePacket, CryptoError> {
    let author_signing_key = ed25519_derive_public_key(signing_private_key)?;
    let preimage = BoardTombstonePacket::signing_bytes_for(&post_id, deleted_at_ms);
    let signature = ed25519_sign(signing_private_key, &preimage)?;
    Ok(BoardTombstonePacket {
        post_id,
        author_signing_key,
        deleted_at_ms,
        signature,
    })
}

/// Verifies a `BoardTombstonePacket`'s Ed25519 signature against its embedded author key.
pub fn verify_board_tombstone(tombstone: &BoardTombstonePacket) -> bool {
    let preimage = tombstone.signing_bytes();
    ed25519_verify(
        &tombstone.author_signing_key,
        &preimage,
        &tombstone.signature,
    )
}

/// Verifies any decoded `BoardWire` variant.
pub fn verify_board_wire(wire: &BoardWire) -> bool {
    match wire {
        BoardWire::Post(post) => verify_board_post(post),
        BoardWire::Tombstone(tombstone) => verify_board_tombstone(tombstone),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitchat_wire::BOARD_URGENT_FLAG;

    #[test]
    fn board_post_and_tombstone_sign_verify_and_tamper_reject() {
        let priv_key = [0x42u8; 32];
        let post = sign_board_post(
            [0x10; 16],
            "9q8yy".to_string(),
            "Water station open".to_string(),
            "alice".to_string(),
            1_760_000_000_000,
            1_760_003_600_000,
            BOARD_URGENT_FLAG,
            &priv_key,
        )
        .unwrap();
        assert!(verify_board_post(&post));
        assert!(verify_board_wire(&BoardWire::Post(post.clone())));

        let mut tampered = post.clone();
        tampered.flags = 0;
        assert!(!verify_board_post(&tampered));

        let tomb = sign_board_tombstone(post.post_id, 1_760_000_500_000, &priv_key).unwrap();
        assert!(verify_board_tombstone(&tomb));
        assert!(verify_board_wire(&BoardWire::Tombstone(tomb.clone())));

        let mut tampered_tomb = tomb;
        tampered_tomb.deleted_at_ms += 1;
        assert!(!verify_board_tombstone(&tampered_tomb));
    }
}
