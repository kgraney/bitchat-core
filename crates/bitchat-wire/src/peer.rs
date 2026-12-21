use sha2::{Digest, Sha256};

/// Feature capabilities a peer advertises in its announce packet and
/// authenticated peer state.
///
/// Encoded as a minimal little-endian byte sequence (always at least 1 byte,
/// trailing zero bytes omitted). Decoders keep the low 64 bits and preserve
/// unknown bits verbatim for forward compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PeerCapabilities(pub u64);

impl PeerCapabilities {
    pub const EMPTY: Self = Self(0);
    pub const PREKEYS: Self = Self(1 << 0);
    pub const WIFI_BULK: Self = Self(1 << 1);
    pub const GATEWAY: Self = Self(1 << 2);
    pub const GROUPS: Self = Self(1 << 3);
    pub const BOARD: Self = Self(1 << 4);
    pub const VOUCH: Self = Self(1 << 5);
    pub const MESH_DIAGNOSTICS: Self = Self(1 << 6);
    pub const BRIDGE: Self = Self(1 << 7);
    pub const PRIVATE_MEDIA: Self = Self(1 << 8);
    pub const PRIVATE_MEDIA_RECEIPTS: Self = Self(1 << 9);
    pub const NON_DESTRUCTIVE_NOISE_REPLACEMENT: Self = Self(1 << 10);
    pub const UWB_RANGING: Self = Self(1 << 11);
    pub const LORA_BRIDGE: Self = Self(1 << 12);

    pub const fn raw_value(self) -> u64 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Minimal little-endian encoding; always at least one byte (`[0x00]` for empty).
    pub fn encode(self) -> Vec<u8> {
        let mut value = self.0;
        let mut out = Vec::with_capacity(8);
        loop {
            out.push((value & 0xFF) as u8);
            value >>= 8;
            if value == 0 {
                break;
            }
        }
        out
    }

    /// Decode little-endian capability bytes; bytes beyond the low 64 bits are ignored.
    pub fn decode(data: &[u8]) -> Self {
        let mut value: u64 = 0;
        for (idx, &byte) in data.iter().take(8).enumerate() {
            value |= (byte as u64) << (8 * idx);
        }
        Self(value)
    }

    /// Strict decode requiring canonical minimal encoding (1..=8 bytes, no trailing zeros
    /// unless representing `[0x00]`). Used by `AuthenticatedPeerStatePacket`.
    pub fn decode_canonical(data: &[u8]) -> Option<Self> {
        if data.is_empty() || data.len() > 8 {
            return None;
        }
        let decoded = Self::decode(data);
        if decoded.encode() == data {
            Some(decoded)
        } else {
            None
        }
    }
}

/// Full 32-byte SHA-256 fingerprint of a peer's Noise static public key.
pub fn public_key_fingerprint(public_key: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(public_key);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Lowercase hex encoding of a peer's 32-byte SHA-256 fingerprint (64 hex chars).
pub fn public_key_fingerprint_hex(public_key: &[u8]) -> String {
    bytes_to_lower_hex(&public_key_fingerprint(public_key))
}

/// 8-byte short routing peer ID derived from the first 8 bytes of `SHA-256(public_key)`.
pub fn short_peer_id_bytes(public_key: &[u8]) -> [u8; 8] {
    let fp = public_key_fingerprint(public_key);
    let mut out = [0u8; 8];
    out.copy_from_slice(&fp[..8]);
    out
}

/// Lowercase 16-char hex short peer ID derived from `SHA-256(public_key)[..8]`.
pub fn short_peer_id_hex(public_key: &[u8]) -> String {
    bytes_to_lower_hex(&short_peer_id_bytes(public_key))
}

pub(crate) fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub(crate) fn parse_hex_bytes(hex_str: &str) -> Option<Vec<u8>> {
    if !hex_str.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex_str.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
