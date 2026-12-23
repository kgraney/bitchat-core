use crate::error::WireError;

pub const MESH_PING_NONCE_SIZE: usize = 8;
pub const MESH_PING_ENCODED_SIZE: usize = MESH_PING_NONCE_SIZE + 1;

/// Wire payload shared by `MessageType::Ping (0x26)` and `MessageType::Pong (0x27)`.
///
/// Layout (9 bytes; trailing bytes accepted on decode for forward compatibility):
/// - `0..8`: random nonce (pong echoes the ping's nonce)
/// - `8`:    `origin_ttl` (initial TTL at launch, so receiver computes `hop_count`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshPingPayload {
    pub nonce: [u8; MESH_PING_NONCE_SIZE],
    pub origin_ttl: u8,
}

impl MeshPingPayload {
    pub fn encode(&self) -> [u8; MESH_PING_ENCODED_SIZE] {
        let mut out = [0u8; MESH_PING_ENCODED_SIZE];
        out[0..MESH_PING_NONCE_SIZE].copy_from_slice(&self.nonce);
        out[MESH_PING_NONCE_SIZE] = self.origin_ttl;
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < MESH_PING_ENCODED_SIZE {
            return Err(WireError::TruncatedFrame);
        }
        let mut nonce = [0u8; MESH_PING_NONCE_SIZE];
        nonce.copy_from_slice(&bytes[0..MESH_PING_NONCE_SIZE]);
        Ok(Self {
            nonce,
            origin_ttl: bytes[MESH_PING_NONCE_SIZE],
        })
    }

    /// Number of links a packet crossed: `(origin_ttl - received_ttl) + 1`
    /// (directly connected peer is 1 hop away). Returns `None` when `received_ttl > origin_ttl`.
    pub const fn hop_count(origin_ttl: u8, received_ttl: u8) -> Option<u16> {
        if origin_ttl < received_ttl {
            return None;
        }
        Some((origin_ttl - received_ttl) as u16 + 1)
    }
}
