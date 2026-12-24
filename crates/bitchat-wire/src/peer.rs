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
    let (pairs, rem) = hex_str.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_b, lo_b] in pairs {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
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

// ---------------------------------------------------------------------------
// Unified 8-Prefix PeerId Model (matches iOS BitFoundation PeerID.swift)
// ---------------------------------------------------------------------------

/// All 8 canonical routing / identity prefixes recognized by BitChat iOS & Android.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerIdPrefix {
    Bare,
    Mesh,
    Name,
    Noise,
    NostrUnderscore,
    NostrColon,
    Group,
    Bridge,
}

impl PeerIdPrefix {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bare => "",
            Self::Mesh => "mesh:",
            Self::Name => "name:",
            Self::Noise => "noise:",
            Self::NostrUnderscore => "nostr_",
            Self::NostrColon => "nostr:",
            Self::Group => "group_",
            Self::Bridge => "bridge:",
        }
    }
}

/// Parsed BitChat peer/conversation identifier unifying all 8 prefix namespaces.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UnifiedPeerId {
    pub prefix: PeerIdPrefix,
    pub bare: String,
}

impl UnifiedPeerId {
    /// Parses `raw` into `(prefix, bare)` recognizing all 8 prefixes (`mesh:`, `name:`, `noise:`,
    /// `nostr_`, `nostr:`, `group_`, `bridge:`, or bare `""`).
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        let prefixes = [
            PeerIdPrefix::Mesh,
            PeerIdPrefix::Name,
            PeerIdPrefix::Noise,
            PeerIdPrefix::NostrUnderscore,
            PeerIdPrefix::NostrColon,
            PeerIdPrefix::Group,
            PeerIdPrefix::Bridge,
        ];
        for p in prefixes {
            let p_str = p.as_str();
            if trimmed.len() >= p_str.len()
                && trimmed.as_bytes()[..p_str.len()].eq_ignore_ascii_case(p_str.as_bytes())
            {
                return Self {
                    prefix: p,
                    bare: trimmed[p_str.len()..].to_owned(),
                };
            }
        }
        Self {
            prefix: PeerIdPrefix::Bare,
            bare: trimmed.to_owned(),
        }
    }

    pub fn canonical_string(&self) -> String {
        let mut out = String::with_capacity(self.prefix.as_str().len() + self.bare.len());
        out.push_str(self.prefix.as_str());
        if self.is_hex_id() || matches!(self.prefix, PeerIdPrefix::Noise | PeerIdPrefix::Group) {
            out.push_str(&self.bare.to_ascii_lowercase());
        } else {
            out.push_str(&self.bare);
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.bare.is_empty()
    }

    pub fn is_hex_id(&self) -> bool {
        !self.bare.is_empty() && self.bare.bytes().all(|b| b.is_ascii_hexdigit())
    }

    pub fn is_short_mesh_id(&self) -> bool {
        self.bare.len() == 16 && self.is_hex_id()
    }

    pub fn is_noise_static_key(&self) -> bool {
        self.bare.len() == 64 && self.is_hex_id()
    }

    pub fn is_nostr(&self) -> bool {
        matches!(
            self.prefix,
            PeerIdPrefix::NostrUnderscore | PeerIdPrefix::NostrColon
        )
    }

    pub fn is_group(&self) -> bool {
        self.prefix == PeerIdPrefix::Group
    }

    pub fn is_bridge(&self) -> bool {
        self.prefix == PeerIdPrefix::Bridge
    }

    /// Converts a bare/noise 64-hex static key to its 16-hex short routing peer ID (`SHA256(pk)[..8]`),
    /// or returns the lowercased 16-hex short ID when already short. Returns `None` for non-mesh
    /// namespaces (`name:`, `nostr_`, `nostr:`, `group_`, `bridge:`) or invalid hex.
    pub fn to_short_hex(&self) -> Option<String> {
        if !matches!(
            self.prefix,
            PeerIdPrefix::Bare | PeerIdPrefix::Mesh | PeerIdPrefix::Noise
        ) {
            return None;
        }
        if self.is_short_mesh_id() {
            return Some(self.bare.to_ascii_lowercase());
        }
        if self.is_noise_static_key() {
            let bytes = parse_hex_bytes(&self.bare)?;
            if bytes.len() == 32 {
                return Some(short_peer_id_hex(&bytes));
            }
        }
        None
    }
}

#[cfg(test)]
mod unified_peer_id_tests {
    use super::*;

    #[test]
    fn unified_peer_id_parses_all_eight_prefixes_and_collapses_noise_keys() {
        let key = [0x42u8; 32];
        let key_hex = bytes_to_lower_hex(&key);
        let expected_short = short_peer_id_hex(&key);

        let p_noise = UnifiedPeerId::parse(&format!("NOISE:{}", key_hex.to_uppercase()));
        assert_eq!(p_noise.prefix, PeerIdPrefix::Noise);
        assert!(p_noise.is_noise_static_key());
        assert_eq!(
            p_noise.to_short_hex().as_deref(),
            Some(expected_short.as_str())
        );

        let p_mesh = UnifiedPeerId::parse(&format!("mesh:{expected_short}"));
        assert_eq!(p_mesh.prefix, PeerIdPrefix::Mesh);
        assert_eq!(
            p_mesh.to_short_hex().as_deref(),
            Some(expected_short.as_str())
        );

        assert_eq!(
            UnifiedPeerId::parse("name:alice").prefix,
            PeerIdPrefix::Name
        );
        assert!(UnifiedPeerId::parse("name:alice").to_short_hex().is_none());
        assert!(UnifiedPeerId::parse("nostr_abc").is_nostr());
        assert!(UnifiedPeerId::parse("nostr:abc").is_nostr());
        assert!(UnifiedPeerId::parse("group_0011").is_group());
        assert!(UnifiedPeerId::parse("bridge:9q8y").is_bridge());
        assert_eq!(
            UnifiedPeerId::parse(&expected_short).prefix,
            PeerIdPrefix::Bare
        );
    }
}
