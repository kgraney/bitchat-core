use std::collections::HashSet;

use crate::error::WireError;
use crate::tlv::{TlvLengthWidth, TlvReader, TlvStep, TlvWriter};

pub const PREKEY_KEY_SIZE: usize = 32;
pub const PREKEY_SIGNATURE_SIZE: usize = 64;
pub const PREKEY_MAX_COUNT: usize = 8;
const PREKEY_ENTRY_SIZE: usize = 4 + PREKEY_KEY_SIZE;
const PREKEY_SIGNING_CONTEXT: &[u8] = b"bitchat-prekey-bundle-v1";

const TLV_NOISE_STATIC_KEY: u8 = 0x01;
const TLV_PREKEYS: u8 = 0x02;
const TLV_GENERATED_AT: u8 = 0x03;
const TLV_SIGNATURE: u8 = 0x04;

/// One Curve25519 one-time prekey inside a `PrekeyBundle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrekeyEntry {
    pub id: u32,
    pub public_key: [u8; PREKEY_KEY_SIZE],
}

/// TLV payload for gossiped one-time prekey bundles (`MessageType::PrekeyBundle = 0x24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrekeyBundle {
    pub noise_static_public_key: [u8; PREKEY_KEY_SIZE],
    pub prekeys: Vec<PrekeyEntry>,
    pub generated_at: u64,
    pub signature: [u8; PREKEY_SIGNATURE_SIZE],
}

impl PrekeyBundle {
    /// Canonical bytes covered by the owner's Ed25519 signature (matches iOS `PrekeyBundle.signableBytes()`).
    pub fn signable_bytes(&self) -> Vec<u8> {
        let count = self.prekeys.len().min(255);
        let mut out = Vec::with_capacity(
            1 + PREKEY_SIGNING_CONTEXT.len() + PREKEY_KEY_SIZE + 1 + count * PREKEY_ENTRY_SIZE + 8,
        );
        out.push(PREKEY_SIGNING_CONTEXT.len() as u8);
        out.extend_from_slice(PREKEY_SIGNING_CONTEXT);
        out.extend_from_slice(&self.noise_static_public_key);
        out.push(count as u8);
        for prekey in self.prekeys.iter().take(count) {
            out.extend_from_slice(&prekey.id.to_be_bytes());
            out.extend_from_slice(&prekey.public_key);
        }
        out.extend_from_slice(&self.generated_at.to_be_bytes());
        out
    }

    pub fn validate(&self) -> Result<(), WireError> {
        if self.prekeys.is_empty() || self.prekeys.len() > PREKEY_MAX_COUNT {
            return Err(WireError::InvalidPayload("prekey count out of bounds"));
        }
        let mut seen = HashSet::with_capacity(self.prekeys.len());
        for p in &self.prekeys {
            if !seen.insert(p.id) {
                return Err(WireError::InvalidPayload("duplicate prekey ID"));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let mut entries = Vec::with_capacity(self.prekeys.len() * PREKEY_ENTRY_SIZE);
        for p in &self.prekeys {
            entries.extend_from_slice(&p.id.to_be_bytes());
            entries.extend_from_slice(&p.public_key);
        }
        let mut writer = TlvWriter::with_capacity(
            TlvLengthWidth::TwoBytes,
            4 * 3 + PREKEY_KEY_SIZE + entries.len() + 8 + PREKEY_SIGNATURE_SIZE,
        );
        if !writer.append(TLV_NOISE_STATIC_KEY, &self.noise_static_public_key)
            || !writer.append(TLV_PREKEYS, &entries)
            || !writer.append(TLV_GENERATED_AT, &self.generated_at.to_be_bytes())
            || !writer.append(TLV_SIGNATURE, &self.signature)
        {
            return Err(WireError::MalformedTlv);
        }
        Ok(writer.into_bytes())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut reader = TlvReader::new(bytes, TlvLengthWidth::TwoBytes);
        let mut noise_static: Option<[u8; PREKEY_KEY_SIZE]> = None;
        let mut prekeys: Option<Vec<PrekeyEntry>> = None;
        let mut generated_at: Option<u64> = None;
        let mut signature: Option<[u8; PREKEY_SIGNATURE_SIZE]> = None;

        loop {
            match reader.next(false) {
                TlvStep::End => break,
                TlvStep::Malformed => return Err(WireError::MalformedTlv),
                TlvStep::Entry { tag, value } => match tag {
                    TLV_NOISE_STATIC_KEY => {
                        let key: [u8; PREKEY_KEY_SIZE] =
                            value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        noise_static = Some(key);
                    }
                    TLV_PREKEYS => {
                        if value.is_empty()
                            || !value.len().is_multiple_of(PREKEY_ENTRY_SIZE)
                            || value.len() / PREKEY_ENTRY_SIZE > PREKEY_MAX_COUNT
                        {
                            return Err(WireError::MalformedTlv);
                        }
                        let mut parsed = Vec::with_capacity(value.len() / PREKEY_ENTRY_SIZE);
                        let mut pos = 0;
                        while pos < value.len() {
                            let id = u32::from_be_bytes([
                                value[pos],
                                value[pos + 1],
                                value[pos + 2],
                                value[pos + 3],
                            ]);
                            let mut pk = [0u8; PREKEY_KEY_SIZE];
                            pk.copy_from_slice(&value[pos + 4..pos + PREKEY_ENTRY_SIZE]);
                            parsed.push(PrekeyEntry { id, public_key: pk });
                            pos += PREKEY_ENTRY_SIZE;
                        }
                        prekeys = Some(parsed);
                    }
                    TLV_GENERATED_AT => {
                        let ts_bytes: [u8; 8] =
                            value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        generated_at = Some(u64::from_be_bytes(ts_bytes));
                    }
                    TLV_SIGNATURE => {
                        let sig: [u8; PREKEY_SIGNATURE_SIZE] =
                            value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        signature = Some(sig);
                    }
                    _ => {}
                },
            }
        }

        let bundle = Self {
            noise_static_public_key: noise_static
                .ok_or(WireError::MissingRequiredField("noise_static_public_key"))?,
            prekeys: prekeys.ok_or(WireError::MissingRequiredField("prekeys"))?,
            generated_at: generated_at.ok_or(WireError::MissingRequiredField("generated_at"))?,
            signature: signature.ok_or(WireError::MissingRequiredField("signature"))?,
        };
        bundle.validate()?;
        Ok(bundle)
    }
}
