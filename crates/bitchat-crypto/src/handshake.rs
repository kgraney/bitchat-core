use crate::cipher::NoiseCipherState;
use crate::error::CryptoError;
use crate::keys::{x25519_dh, X25519Keypair};
use crate::symmetric::NoiseSymmetricState;

/// Supported Noise handshake patterns (all over 25519_ChaChaPoly_SHA256).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoisePattern {
    /// Interactive mutual authentication (`-> e`, `<- e, ee, s, es`, `-> s, se`).
    XX,
    /// Initiator knows responder's static key upfront (`<- s`, `-> e, es, s, ss`, `<- e, ee, se`).
    IK,
    /// Anonymous initiator, responder static key known upfront (`<- s`, `-> e, es`, `<- e, ee`).
    NK,
    /// One-way authenticated message to known static key (`<- s`, `-> e, es, s, ss`).
    X,
}

impl NoisePattern {
    pub const fn protocol_name(self) -> &'static str {
        match self {
            Self::XX => "Noise_XX_25519_ChaChaPoly_SHA256",
            Self::IK => "Noise_IK_25519_ChaChaPoly_SHA256",
            Self::NK => "Noise_NK_25519_ChaChaPoly_SHA256",
            Self::X => "Noise_X_25519_ChaChaPoly_SHA256",
        }
    }

    fn message_patterns(self) -> &'static [&'static [Token]] {
        match self {
            Self::XX => &[
                &[Token::E],
                &[Token::E, Token::EE, Token::S, Token::ES],
                &[Token::S, Token::SE],
            ],
            Self::IK => &[
                &[Token::E, Token::ES, Token::S, Token::SS],
                &[Token::E, Token::EE, Token::SE],
            ],
            Self::NK => &[&[Token::E, Token::ES], &[Token::E, Token::EE]],
            Self::X => &[&[Token::E, Token::ES, Token::S, Token::SS]],
        }
    }

    const fn has_responder_pre_message_s(self) -> bool {
        matches!(self, Self::IK | Self::NK | Self::X)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseRole {
    Initiator,
    Responder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    E,
    S,
    EE,
    ES,
    SE,
    SS,
}

/// Completed transport ciphers + authenticated handshake metadata.
pub struct NoiseTransportPair {
    pub send_cipher: NoiseCipherState,
    pub receive_cipher: NoiseCipherState,
    pub handshake_hash: [u8; 32],
    pub remote_static_public_key: Option<[u8; 32]>,
}

/// Low-level Noise Protocol Framework handshake state machine (Rev 34).
pub struct NoiseHandshakeState {
    role: NoiseRole,
    pattern: NoisePattern,
    symmetric: NoiseSymmetricState,
    local_static: Option<X25519Keypair>,
    local_ephemeral: Option<X25519Keypair>,
    fixed_ephemeral: Option<X25519Keypair>,
    remote_static: Option<[u8; 32]>,
    remote_ephemeral: Option<[u8; 32]>,
    message_index: usize,
    is_my_turn: bool,
}

impl NoiseHandshakeState {
    pub fn new(
        pattern: NoisePattern,
        role: NoiseRole,
        prologue: &[u8],
        local_static: Option<X25519Keypair>,
        remote_static: Option<[u8; 32]>,
    ) -> Result<Self, CryptoError> {
        Self::new_with_fixed_ephemeral(pattern, role, prologue, local_static, remote_static, None)
    }

    /// Construct a handshake state with an optional deterministic ephemeral keypair
    /// (for verifying official Noise specification test vectors).
    pub fn new_with_fixed_ephemeral(
        pattern: NoisePattern,
        role: NoiseRole,
        prologue: &[u8],
        local_static: Option<X25519Keypair>,
        remote_static: Option<[u8; 32]>,
        fixed_ephemeral: Option<X25519Keypair>,
    ) -> Result<Self, CryptoError> {
        let mut symmetric = NoiseSymmetricState::new(pattern.protocol_name());
        symmetric.mix_hash(prologue);

        if pattern.has_responder_pre_message_s() {
            match role {
                NoiseRole::Initiator => {
                    let rs = remote_static.ok_or(CryptoError::HandshakeFailed(
                        "remote static key required for pre-message pattern",
                    ))?;
                    symmetric.mix_hash(&rs);
                }
                NoiseRole::Responder => {
                    let ls = local_static.as_ref().ok_or(CryptoError::HandshakeFailed(
                        "local static key required for pre-message pattern",
                    ))?;
                    symmetric.mix_hash(ls.public_key_bytes());
                }
            }
        }

        let is_my_turn = role == NoiseRole::Initiator;
        Ok(Self {
            role,
            pattern,
            symmetric,
            local_static,
            local_ephemeral: None,
            fixed_ephemeral,
            remote_static,
            remote_ephemeral: None,
            message_index: 0,
            is_my_turn,
        })
    }

    pub fn is_complete(&self) -> bool {
        self.message_index >= self.pattern.message_patterns().len()
    }

    pub fn remote_static_public_key(&self) -> Option<[u8; 32]> {
        self.remote_static
    }

    pub fn handshake_hash(&self) -> [u8; 32] {
        self.symmetric.handshake_hash()
    }

    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if self.is_complete() || !self.is_my_turn {
            return Err(CryptoError::InvalidState);
        }
        let tokens = self.pattern.message_patterns()[self.message_index];
        let mut out = Vec::with_capacity(96 + payload.len());

        for &token in tokens {
            match token {
                Token::E => {
                    let ephem = match self.fixed_ephemeral.take() {
                        Some(fixed) => fixed,
                        None => X25519Keypair::generate()?,
                    };
                    out.extend_from_slice(ephem.public_key_bytes());
                    self.symmetric.mix_hash(ephem.public_key_bytes());
                    self.local_ephemeral = Some(ephem);
                }
                Token::S => {
                    let s_pub = *self
                        .local_static
                        .as_ref()
                        .ok_or(CryptoError::HandshakeFailed("missing local static key"))?
                        .public_key_bytes();
                    let encrypted_s = self.symmetric.encrypt_and_hash(&s_pub)?;
                    out.extend_from_slice(&encrypted_s);
                }
                Token::EE => self.mix_dh_ee()?,
                Token::ES => self.mix_dh_es()?,
                Token::SE => self.mix_dh_se()?,
                Token::SS => self.mix_dh_ss()?,
            }
        }

        let encrypted_payload = self.symmetric.encrypt_and_hash(payload)?;
        out.extend_from_slice(&encrypted_payload);

        self.message_index += 1;
        self.is_my_turn = false;
        Ok(out)
    }

    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if self.is_complete() || self.is_my_turn {
            return Err(CryptoError::InvalidState);
        }
        let tokens = self.pattern.message_patterns()[self.message_index];
        let mut cursor = 0usize;

        for &token in tokens {
            match token {
                Token::E => {
                    if message.len().saturating_sub(cursor) < 32 {
                        return Err(CryptoError::HandshakeFailed("truncated ephemeral key"));
                    }
                    let mut re = [0u8; 32];
                    re.copy_from_slice(&message[cursor..cursor + 32]);
                    cursor += 32;
                    self.symmetric.mix_hash(&re);
                    self.remote_ephemeral = Some(re);
                }
                Token::S => {
                    let has_key = self.message_index > 0
                        || matches!(self.pattern, NoisePattern::IK | NoisePattern::X);
                    let enc_len = if has_key { 48 } else { 32 };
                    if message.len().saturating_sub(cursor) < enc_len {
                        return Err(CryptoError::HandshakeFailed("truncated static key"));
                    }
                    let slice = &message[cursor..cursor + enc_len];
                    cursor += enc_len;
                    let dec = self.symmetric.decrypt_and_hash(slice)?;
                    let rs: [u8; 32] = dec
                        .try_into()
                        .map_err(|_| CryptoError::HandshakeFailed("invalid static key size"))?;
                    self.remote_static = Some(rs);
                }
                Token::EE => self.mix_dh_ee()?,
                Token::ES => self.mix_dh_es()?,
                Token::SE => self.mix_dh_se()?,
                Token::SS => self.mix_dh_ss()?,
            }
        }

        let payload = self.symmetric.decrypt_and_hash(&message[cursor..])?;

        self.message_index += 1;
        self.is_my_turn = true;
        Ok(payload)
    }

    /// Split a completed handshake into `(send, receive)` transport ciphers + 32-byte `handshake_hash`.
    pub fn into_transport(
        self,
        use_extracted_nonce: bool,
    ) -> Result<NoiseTransportPair, CryptoError> {
        if !self.is_complete() {
            return Err(CryptoError::NotEstablished);
        }
        let remote_static = self.remote_static;
        let role = self.role;
        let (c1, c2, h) = self.symmetric.split(use_extracted_nonce);
        let (send_cipher, receive_cipher) = match role {
            NoiseRole::Initiator => (c1, c2),
            NoiseRole::Responder => (c2, c1),
        };
        Ok(NoiseTransportPair {
            send_cipher,
            receive_cipher,
            handshake_hash: h,
            remote_static_public_key: remote_static,
        })
    }

    fn mix_dh_ee(&mut self) -> Result<(), CryptoError> {
        let le = self
            .local_ephemeral
            .as_ref()
            .ok_or(CryptoError::HandshakeFailed("missing local ephemeral"))?;
        let re = self
            .remote_ephemeral
            .as_ref()
            .ok_or(CryptoError::HandshakeFailed("missing remote ephemeral"))?;
        let shared = x25519_dh(le.private_key_bytes(), re)?;
        self.symmetric.mix_key(&shared);
        Ok(())
    }

    fn mix_dh_es(&mut self) -> Result<(), CryptoError> {
        let shared = match self.role {
            NoiseRole::Initiator => {
                let le = self
                    .local_ephemeral
                    .as_ref()
                    .ok_or(CryptoError::HandshakeFailed("missing local ephemeral"))?;
                let rs = self
                    .remote_static
                    .as_ref()
                    .ok_or(CryptoError::HandshakeFailed("missing remote static"))?;
                x25519_dh(le.private_key_bytes(), rs)?
            }
            NoiseRole::Responder => {
                let ls = self
                    .local_static
                    .as_ref()
                    .ok_or(CryptoError::HandshakeFailed("missing local static"))?;
                let re = self
                    .remote_ephemeral
                    .as_ref()
                    .ok_or(CryptoError::HandshakeFailed("missing remote ephemeral"))?;
                x25519_dh(ls.private_key_bytes(), re)?
            }
        };
        self.symmetric.mix_key(&shared);
        Ok(())
    }

    fn mix_dh_se(&mut self) -> Result<(), CryptoError> {
        let shared = match self.role {
            NoiseRole::Initiator => {
                let ls = self
                    .local_static
                    .as_ref()
                    .ok_or(CryptoError::HandshakeFailed("missing local static"))?;
                let re = self
                    .remote_ephemeral
                    .as_ref()
                    .ok_or(CryptoError::HandshakeFailed("missing remote ephemeral"))?;
                x25519_dh(ls.private_key_bytes(), re)?
            }
            NoiseRole::Responder => {
                let le = self
                    .local_ephemeral
                    .as_ref()
                    .ok_or(CryptoError::HandshakeFailed("missing local ephemeral"))?;
                let rs = self
                    .remote_static
                    .as_ref()
                    .ok_or(CryptoError::HandshakeFailed("missing remote static"))?;
                x25519_dh(le.private_key_bytes(), rs)?
            }
        };
        self.symmetric.mix_key(&shared);
        Ok(())
    }

    fn mix_dh_ss(&mut self) -> Result<(), CryptoError> {
        let ls = self
            .local_static
            .as_ref()
            .ok_or(CryptoError::HandshakeFailed("missing local static"))?;
        let rs = self
            .remote_static
            .as_ref()
            .ok_or(CryptoError::HandshakeFailed("missing remote static"))?;
        let shared = x25519_dh(ls.private_key_bytes(), rs)?;
        self.symmetric.mix_key(&shared);
        Ok(())
    }
}
