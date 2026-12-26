//! Wire codec and canonical signing preimages for `MessageType::BoardPost` (`0x23`)
//! bulletin-board notices and signed tombstones, matching iOS `BoardPackets.swift`
//! and `PostExpiry.swift` byte-for-byte.

use crate::error::WireError;
use crate::tlv::{TlvLengthWidth, TlvReader, TlvStep, TlvWriter};

pub const BOARD_POST_ID_LEN: usize = 16;
pub const BOARD_SIGNING_KEY_LEN: usize = 32;
pub const BOARD_SIGNATURE_LEN: usize = 64;
pub const BOARD_CONTENT_MAX_BYTES: usize = 512;
pub const BOARD_NICKNAME_MAX_BYTES: usize = 64;
pub const BOARD_GEOHASH_MAX_LEN: usize = 12;
/// Posts may live at most 7 days past their creation timestamp.
pub const BOARD_MAX_LIFETIME_MS: u64 = 7 * 24 * 60 * 60 * 1000;
pub const BOARD_POST_SIGNING_CONTEXT: &str = "bitchat-board-v1";
pub const BOARD_TOMBSTONE_SIGNING_CONTEXT: &str = "bitchat-board-del-v1";
pub const BOARD_URGENT_FLAG: u8 = 0x01;

const TLV_KIND: u8 = 0x01;
const TLV_POST_ID: u8 = 0x02;
const TLV_GEOHASH: u8 = 0x03;
const TLV_CONTENT: u8 = 0x04;
const TLV_AUTHOR_SIGNING_KEY: u8 = 0x05;
const TLV_AUTHOR_NICKNAME: u8 = 0x06;
const TLV_CREATED_AT: u8 = 0x07;
const TLV_EXPIRES_AT: u8 = 0x08;
const TLV_FLAGS: u8 = 0x09;
const TLV_SIGNATURE: u8 = 0x0A;
const TLV_DELETED_AT: u8 = 0x0B;

const KIND_POST: u8 = 0x01;
const KIND_TOMBSTONE: u8 = 0x02;

/// Lifetime options for place-feed posts and mesh/location bulletin-board notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PostExpiry {
    Hours1,
    Hours6,
    Hours24,
    Days7,
    Permanent,
}

impl PostExpiry {
    pub const DEFAULT_PERMANENT_CAPABLE: Self = Self::Permanent;
    pub const DEFAULT_MESH: Self = Self::Days7;

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hours1 => "1h",
            Self::Hours6 => "6h",
            Self::Hours24 => "24h",
            Self::Days7 => "7d",
            Self::Permanent => "permanent",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "1h" => Some(Self::Hours1),
            "6h" => Some(Self::Hours6),
            "24h" => Some(Self::Hours24),
            "7d" => Some(Self::Days7),
            "permanent" => Some(Self::Permanent),
            _ => None,
        }
    }

    pub const fn is_permanent(self) -> bool {
        matches!(self, Self::Permanent)
    }

    /// Retention duration in seconds, or `None` for permanent posts (no NIP-40 expiration tag).
    pub const fn duration_secs(self) -> Option<u64> {
        match self {
            Self::Hours1 => Some(60 * 60),
            Self::Hours6 => Some(6 * 60 * 60),
            Self::Hours24 => Some(24 * 60 * 60),
            Self::Days7 => Some(7 * 24 * 60 * 60),
            Self::Permanent => None,
        }
    }

    pub const fn duration_ms(self) -> Option<u64> {
        match self.duration_secs() {
            Some(secs) => Some(secs * 1000),
            None => None,
        }
    }

    /// Computes expiration timestamp in ms from `created_at_ms`, or `None` if permanent.
    pub const fn expiration_ms(self, created_at_ms: u64) -> Option<u64> {
        match self.duration_ms() {
            Some(dur) => Some(created_at_ms.saturating_add(dur)),
            None => None,
        }
    }

    pub fn options(allows_permanent: bool) -> Vec<Self> {
        if allows_permanent {
            vec![
                Self::Hours1,
                Self::Hours6,
                Self::Hours24,
                Self::Days7,
                Self::Permanent,
            ]
        } else {
            vec![Self::Hours1, Self::Hours6, Self::Hours24, Self::Days7]
        }
    }

    /// Resolves initial composer expiry matching iOS `PostExpiry.lastUsed`.
    pub fn resolve_initial(allows_permanent: bool, saved_mesh_raw: Option<&str>) -> Self {
        if allows_permanent {
            return Self::DEFAULT_PERMANENT_CAPABLE;
        }
        if let Some(raw) = saved_mesh_raw {
            if let Some(parsed) = Self::parse(raw) {
                if !parsed.is_permanent() {
                    return parsed;
                }
            }
        }
        Self::DEFAULT_MESH
    }
}

/// Checks whether `geohash` is valid for a board post (`""` for mesh-local board,
/// or 1..=12 lowercase base32 geohash characters).
pub fn is_valid_board_geohash(geohash: &str) -> bool {
    if geohash.is_empty() {
        return true;
    }
    if geohash.len() > BOARD_GEOHASH_MAX_LEN {
        return false;
    }
    geohash.bytes().all(|b| {
        matches!(
            b,
            b'0'..=b'9' | b'b'..=b'h' | b'j' | b'k' | b'm' | b'n' | b'p'..=b'z'
        )
    })
}

fn append_context(out: &mut Vec<u8>, context: &str) {
    let bytes = context.as_bytes();
    let len = bytes.len().min(u8::MAX as usize);
    out.push(len as u8);
    out.extend_from_slice(&bytes[..len]);
}

fn append_length_prefixed(out: &mut Vec<u8>, value: &[u8]) {
    let len = value.len().min(u16::MAX as usize);
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(&value[..len]);
}

/// A signed, persistent bulletin-board notice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardPostPacket {
    pub post_id: [u8; BOARD_POST_ID_LEN],
    /// Empty string scopes the post to the mesh-local board.
    pub geohash: String,
    pub content: String,
    pub author_signing_key: [u8; BOARD_SIGNING_KEY_LEN],
    pub author_nickname: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub flags: u8,
    pub signature: [u8; BOARD_SIGNATURE_LEN],
}

impl BoardPostPacket {
    pub const fn is_urgent(&self) -> bool {
        (self.flags & BOARD_URGENT_FLAG) != 0
    }

    /// Canonical Ed25519 signing preimage matching iOS `BoardPostPacket.signingBytes`.
    #[allow(clippy::too_many_arguments)]
    pub fn signing_bytes_for(
        post_id: &[u8; BOARD_POST_ID_LEN],
        geohash: &str,
        content: &str,
        author_signing_key: &[u8; BOARD_SIGNING_KEY_LEN],
        author_nickname: &str,
        created_at_ms: u64,
        expires_at_ms: u64,
        flags: u8,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            1 + BOARD_POST_SIGNING_CONTEXT.len()
                + BOARD_POST_ID_LEN
                + 2
                + geohash.len()
                + 2
                + content.len()
                + BOARD_SIGNING_KEY_LEN
                + 2
                + author_nickname.len()
                + 8
                + 8
                + 1,
        );
        append_context(&mut out, BOARD_POST_SIGNING_CONTEXT);
        out.extend_from_slice(post_id);
        append_length_prefixed(&mut out, geohash.as_bytes());
        append_length_prefixed(&mut out, content.as_bytes());
        out.extend_from_slice(author_signing_key);
        append_length_prefixed(&mut out, author_nickname.as_bytes());
        out.extend_from_slice(&created_at_ms.to_be_bytes());
        out.extend_from_slice(&expires_at_ms.to_be_bytes());
        out.push(flags);
        out
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes_for(
            &self.post_id,
            &self.geohash,
            &self.content,
            &self.author_signing_key,
            &self.author_nickname,
            self.created_at_ms,
            self.expires_at_ms,
            self.flags,
        )
    }

    pub fn validate_fields(&self) -> Result<(), WireError> {
        if self.content.is_empty() || self.content.len() > BOARD_CONTENT_MAX_BYTES {
            return Err(WireError::MalformedTlv);
        }
        if self.author_nickname.len() > BOARD_NICKNAME_MAX_BYTES {
            return Err(WireError::MalformedTlv);
        }
        if !is_valid_board_geohash(&self.geohash) {
            return Err(WireError::MalformedTlv);
        }
        if self.expires_at_ms <= self.created_at_ms
            || self.expires_at_ms - self.created_at_ms > BOARD_MAX_LIFETIME_MS
        {
            return Err(WireError::MalformedTlv);
        }
        Ok(())
    }
}

/// A signed deletion marker; only the author's signing key can produce a valid one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardTombstonePacket {
    pub post_id: [u8; BOARD_POST_ID_LEN],
    pub author_signing_key: [u8; BOARD_SIGNING_KEY_LEN],
    pub deleted_at_ms: u64,
    pub signature: [u8; BOARD_SIGNATURE_LEN],
}

impl BoardTombstonePacket {
    /// Canonical Ed25519 signing preimage matching iOS `BoardTombstonePacket.signingBytes`.
    pub fn signing_bytes_for(post_id: &[u8; BOARD_POST_ID_LEN], deleted_at_ms: u64) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(1 + BOARD_TOMBSTONE_SIGNING_CONTEXT.len() + BOARD_POST_ID_LEN + 8);
        append_context(&mut out, BOARD_TOMBSTONE_SIGNING_CONTEXT);
        out.extend_from_slice(post_id);
        out.extend_from_slice(&deleted_at_ms.to_be_bytes());
        out
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes_for(&self.post_id, self.deleted_at_ms)
    }
}

/// Decoded `MessageType::BoardPost` (`0x23`) wire payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoardWire {
    Post(BoardPostPacket),
    Tombstone(BoardTombstonePacket),
}

impl BoardWire {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        match self {
            Self::Post(post) => {
                post.validate_fields()?;
                let mut w = TlvWriter::with_capacity(
                    TlvLengthWidth::TwoBytes,
                    192 + post.content.len() + post.author_nickname.len() + post.geohash.len(),
                );
                w.append(TLV_KIND, &[KIND_POST]);
                w.append(TLV_POST_ID, &post.post_id);
                w.append(TLV_GEOHASH, post.geohash.as_bytes());
                w.append(TLV_CONTENT, post.content.as_bytes());
                w.append(TLV_AUTHOR_SIGNING_KEY, &post.author_signing_key);
                w.append(TLV_AUTHOR_NICKNAME, post.author_nickname.as_bytes());
                w.append(TLV_CREATED_AT, &post.created_at_ms.to_be_bytes());
                w.append(TLV_EXPIRES_AT, &post.expires_at_ms.to_be_bytes());
                w.append(TLV_FLAGS, &[post.flags]);
                w.append(TLV_SIGNATURE, &post.signature);
                Ok(w.into_bytes())
            }
            Self::Tombstone(t) => {
                let mut w = TlvWriter::with_capacity(TlvLengthWidth::TwoBytes, 144);
                w.append(TLV_KIND, &[KIND_TOMBSTONE]);
                w.append(TLV_POST_ID, &t.post_id);
                w.append(TLV_AUTHOR_SIGNING_KEY, &t.author_signing_key);
                w.append(TLV_DELETED_AT, &t.deleted_at_ms.to_be_bytes());
                w.append(TLV_SIGNATURE, &t.signature);
                Ok(w.into_bytes())
            }
        }
    }

    /// Structural decode (the caller must still verify the Ed25519 signature before ingesting).
    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        let mut reader = TlvReader::new(data, TlvLengthWidth::TwoBytes);
        let mut kind: Option<u8> = None;
        let mut post_id: Option<[u8; BOARD_POST_ID_LEN]> = None;
        let mut geohash: Option<String> = None;
        let mut content: Option<String> = None;
        let mut author_signing_key: Option<[u8; BOARD_SIGNING_KEY_LEN]> = None;
        let mut author_nickname: Option<String> = None;
        let mut created_at_ms: Option<u64> = None;
        let mut expires_at_ms: Option<u64> = None;
        let mut flags: Option<u8> = None;
        let mut signature: Option<[u8; BOARD_SIGNATURE_LEN]> = None;
        let mut deleted_at_ms: Option<u64> = None;

        loop {
            match reader.next(true) {
                TlvStep::End => break,
                TlvStep::Malformed => return Err(WireError::MalformedTlv),
                TlvStep::Entry { tag, value } => match tag {
                    TLV_KIND => {
                        if kind.is_some() || value.len() != 1 {
                            return Err(WireError::MalformedTlv);
                        }
                        kind = Some(value[0]);
                    }
                    TLV_POST_ID => {
                        if post_id.is_some() {
                            return Err(WireError::MalformedTlv);
                        }
                        let arr: [u8; BOARD_POST_ID_LEN] =
                            value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        post_id = Some(arr);
                    }
                    TLV_GEOHASH => {
                        if geohash.is_some() || value.len() > BOARD_GEOHASH_MAX_LEN {
                            return Err(WireError::MalformedTlv);
                        }
                        let s = std::str::from_utf8(value)
                            .map_err(|_| WireError::InvalidPayload("invalid UTF-8"))?;
                        geohash = Some(s.to_owned());
                    }
                    TLV_CONTENT => {
                        if content.is_some() || value.len() > BOARD_CONTENT_MAX_BYTES {
                            return Err(WireError::MalformedTlv);
                        }
                        let s = std::str::from_utf8(value)
                            .map_err(|_| WireError::InvalidPayload("invalid UTF-8"))?;
                        content = Some(s.to_owned());
                    }
                    TLV_AUTHOR_SIGNING_KEY => {
                        if author_signing_key.is_some() {
                            return Err(WireError::MalformedTlv);
                        }
                        let arr: [u8; BOARD_SIGNING_KEY_LEN] =
                            value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        author_signing_key = Some(arr);
                    }
                    TLV_AUTHOR_NICKNAME => {
                        if author_nickname.is_some() || value.len() > BOARD_NICKNAME_MAX_BYTES {
                            return Err(WireError::MalformedTlv);
                        }
                        let s = std::str::from_utf8(value)
                            .map_err(|_| WireError::InvalidPayload("invalid UTF-8"))?;
                        author_nickname = Some(s.to_owned());
                    }
                    TLV_CREATED_AT => {
                        if created_at_ms.is_some() {
                            return Err(WireError::MalformedTlv);
                        }
                        let arr: [u8; 8] = value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        created_at_ms = Some(u64::from_be_bytes(arr));
                    }
                    TLV_EXPIRES_AT => {
                        if expires_at_ms.is_some() {
                            return Err(WireError::MalformedTlv);
                        }
                        let arr: [u8; 8] = value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        expires_at_ms = Some(u64::from_be_bytes(arr));
                    }
                    TLV_FLAGS => {
                        if flags.is_some() || value.len() != 1 {
                            return Err(WireError::MalformedTlv);
                        }
                        flags = Some(value[0]);
                    }
                    TLV_SIGNATURE => {
                        if signature.is_some() {
                            return Err(WireError::MalformedTlv);
                        }
                        let arr: [u8; BOARD_SIGNATURE_LEN] =
                            value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        signature = Some(arr);
                    }
                    TLV_DELETED_AT => {
                        if deleted_at_ms.is_some() {
                            return Err(WireError::MalformedTlv);
                        }
                        let arr: [u8; 8] = value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        deleted_at_ms = Some(u64::from_be_bytes(arr));
                    }
                    _ => continue, // forward compatible; skip unknown TLVs
                },
            }
        }

        let post_id = post_id.ok_or(WireError::MalformedTlv)?;
        let author_signing_key = author_signing_key.ok_or(WireError::MalformedTlv)?;
        let signature = signature.ok_or(WireError::MalformedTlv)?;

        match kind {
            Some(KIND_POST) => {
                let post = BoardPostPacket {
                    post_id,
                    geohash: geohash.ok_or(WireError::MalformedTlv)?,
                    content: content.ok_or(WireError::MalformedTlv)?,
                    author_signing_key,
                    author_nickname: author_nickname.ok_or(WireError::MalformedTlv)?,
                    created_at_ms: created_at_ms.ok_or(WireError::MalformedTlv)?,
                    expires_at_ms: expires_at_ms.ok_or(WireError::MalformedTlv)?,
                    flags: flags.ok_or(WireError::MalformedTlv)?,
                    signature,
                };
                post.validate_fields()?;
                Ok(Self::Post(post))
            }
            Some(KIND_TOMBSTONE) => {
                if flags.is_some() {
                    return Err(WireError::MalformedTlv);
                }
                let deleted_at_ms = deleted_at_ms.ok_or(WireError::MalformedTlv)?;
                Ok(Self::Tombstone(BoardTombstonePacket {
                    post_id,
                    author_signing_key,
                    deleted_at_ms,
                    signature,
                }))
            }
            _ => Err(WireError::MalformedTlv),
        }
    }
}

/// Zero-allocation TLV peek for hot-path relay TTL headroom: returns `true` iff a well-formed
/// `BoardWire` post payload (`TLV_KIND == KIND_POST`) carries a single `TLV_FLAGS` (1 byte) with
/// `BOARD_URGENT_FLAG` set.
pub fn board_wire_urgent_flag(data: &[u8]) -> bool {
    let mut reader = TlvReader::new(data, TlvLengthWidth::TwoBytes);
    let mut kind: Option<u8> = None;
    let mut flags: Option<u8> = None;
    loop {
        match reader.next(true) {
            TlvStep::End => break,
            TlvStep::Malformed => return false,
            TlvStep::Entry { tag, value } => match tag {
                TLV_KIND => {
                    if kind.is_some() || value.len() != 1 {
                        return false;
                    }
                    kind = Some(value[0]);
                }
                TLV_FLAGS => {
                    if flags.is_some() || value.len() != 1 {
                        return false;
                    }
                    flags = Some(value[0]);
                }
                _ => {}
            },
        }
    }
    kind == Some(KIND_POST) && flags.is_some_and(|f| (f & BOARD_URGENT_FLAG) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_post(urgent: bool) -> BoardPostPacket {
        BoardPostPacket {
            post_id: [0x11; 16],
            geohash: "9q8yy".to_string(),
            content: "Shelter open at Pier 3".to_string(),
            author_signing_key: [0x22; 32],
            author_nickname: "alice".to_string(),
            created_at_ms: 1_760_000_000_000,
            expires_at_ms: 1_760_000_000_000 + 3_600_000,
            flags: if urgent { BOARD_URGENT_FLAG } else { 0 },
            signature: [0x33; 64],
        }
    }

    #[test]
    fn post_and_tombstone_roundtrip_and_urgent_peek() {
        let post = sample_post(true);
        let encoded = BoardWire::Post(post.clone()).encode().unwrap();
        assert!(board_wire_urgent_flag(&encoded));
        assert_eq!(BoardWire::decode(&encoded).unwrap(), BoardWire::Post(post));

        let calm = sample_post(false);
        let calm_enc = BoardWire::Post(calm.clone()).encode().unwrap();
        assert!(!board_wire_urgent_flag(&calm_enc));
        assert_eq!(BoardWire::decode(&calm_enc).unwrap(), BoardWire::Post(calm));

        let tomb = BoardTombstonePacket {
            post_id: [0x44; 16],
            author_signing_key: [0x55; 32],
            deleted_at_ms: 1_760_000_123_456,
            signature: [0x66; 64],
        };
        let tomb_enc = BoardWire::Tombstone(tomb.clone()).encode().unwrap();
        assert!(!board_wire_urgent_flag(&tomb_enc));
        assert_eq!(
            BoardWire::decode(&tomb_enc).unwrap(),
            BoardWire::Tombstone(tomb)
        );
    }

    #[test]
    fn post_rejects_bad_lifetime_geohash_and_empty_content() {
        let mut p = sample_post(false);
        p.expires_at_ms = p.created_at_ms + BOARD_MAX_LIFETIME_MS + 1;
        assert!(BoardWire::Post(p).encode().is_err());

        let mut p2 = sample_post(false);
        p2.expires_at_ms = p2.created_at_ms;
        assert!(BoardWire::Post(p2).encode().is_err());

        let mut p3 = sample_post(false);
        p3.geohash = "9Q8YY".to_string(); // uppercase invalid in base32 geohash field
        assert!(BoardWire::Post(p3).encode().is_err());

        let mut p4 = sample_post(false);
        p4.content.clear();
        assert!(BoardWire::Post(p4).encode().is_err());

        // Mesh-local post allows empty geohash.
        let mut mesh = sample_post(false);
        mesh.geohash.clear();
        let enc = BoardWire::Post(mesh.clone()).encode().unwrap();
        assert_eq!(BoardWire::decode(&enc).unwrap(), BoardWire::Post(mesh));
    }

    #[test]
    fn unknown_tlvs_are_skipped_and_signing_bytes_match_layout() {
        let post = sample_post(true);
        let mut enc = BoardWire::Post(post.clone()).encode().unwrap();
        // Append unknown TLV tag 0xFE with 3 bytes
        enc.extend_from_slice(&[0xFE, 0x00, 0x03, 0xAA, 0xBB, 0xCC]);
        assert_eq!(
            BoardWire::decode(&enc).unwrap(),
            BoardWire::Post(post.clone())
        );

        let sb = post.signing_bytes();
        assert_eq!(sb[0] as usize, BOARD_POST_SIGNING_CONTEXT.len());
        assert_eq!(
            &sb[1..1 + BOARD_POST_SIGNING_CONTEXT.len()],
            BOARD_POST_SIGNING_CONTEXT.as_bytes()
        );
        assert_eq!(*sb.last().unwrap(), BOARD_URGENT_FLAG);
    }

    #[test]
    fn post_expiry_helpers_match_ios() {
        assert_eq!(
            PostExpiry::resolve_initial(true, Some("1h")),
            PostExpiry::Permanent
        );
        assert_eq!(
            PostExpiry::resolve_initial(false, Some("1h")),
            PostExpiry::Hours1
        );
        assert_eq!(
            PostExpiry::resolve_initial(false, Some("permanent")),
            PostExpiry::Days7
        );
        assert_eq!(PostExpiry::resolve_initial(false, None), PostExpiry::Days7);
        assert_eq!(
            PostExpiry::Hours6.expiration_ms(1_000),
            Some(1_000 + 6 * 3_600_000)
        );
        assert_eq!(PostExpiry::Permanent.expiration_ms(1_000), None);
    }
}
