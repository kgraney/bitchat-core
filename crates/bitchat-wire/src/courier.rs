use crate::error::WireError;
use crate::tlv::{TlvLengthWidth, TlvReader, TlvStep, TlvWriter};

pub const COURIER_TAG_SIZE: usize = 16;
pub const COURIER_MAX_CIPHERTEXT_BYTES: usize = 16 * 1024;
pub const COURIER_MAX_COPIES: u8 = 8;
pub const COURIER_MAX_LIFETIME_MS: u64 = 24 * 60 * 60 * 1_000;

const TLV_RECIPIENT_TAG: u8 = 0x01;
const TLV_EXPIRY: u8 = 0x02;
const TLV_CIPHERTEXT: u8 = 0x03;
const TLV_COPIES: u8 = 0x04;
const TLV_PREKEY_ID: u8 = 0x05;

/// TLV payload for store-and-forward courier envelopes (`MessageType::CourierEnvelope = 0x04`).
///
/// Uses 2-byte big-endian TLV framing matching iOS `CourierEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CourierEnvelope {
    pub recipient_tag: [u8; COURIER_TAG_SIZE],
    pub expiry_ms: u64,
    pub ciphertext: Vec<u8>,
    pub copies: u8,
    pub prekey_id: Option<u32>,
}

impl CourierEnvelope {
    pub fn new(
        recipient_tag: [u8; COURIER_TAG_SIZE],
        expiry_ms: u64,
        ciphertext: Vec<u8>,
        copies: u8,
        prekey_id: Option<u32>,
    ) -> Self {
        Self {
            recipient_tag,
            expiry_ms,
            ciphertext,
            copies: copies.clamp(1, COURIER_MAX_COPIES),
            prekey_id,
        }
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expiry_ms
    }

    pub fn with_copies(&self, copies: u8) -> Self {
        Self {
            copies: copies.clamp(1, COURIER_MAX_COPIES),
            ..self.clone()
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.ciphertext.is_empty() || self.ciphertext.len() > COURIER_MAX_CIPHERTEXT_BYTES {
            return Err(WireError::InvalidPayload(
                "courier ciphertext length out of range",
            ));
        }
        let copies = self.copies.clamp(1, COURIER_MAX_COPIES);
        let mut writer = TlvWriter::with_capacity(
            TlvLengthWidth::TwoBytes,
            3 * 3 + COURIER_TAG_SIZE + 8 + self.ciphertext.len() + 12,
        );
        if !writer.append(TLV_RECIPIENT_TAG, &self.recipient_tag)
            || !writer.append(TLV_EXPIRY, &self.expiry_ms.to_be_bytes())
            || !writer.append(TLV_CIPHERTEXT, &self.ciphertext)
        {
            return Err(WireError::MalformedTlv);
        }
        if copies > 1 && !writer.append(TLV_COPIES, &[copies]) {
            return Err(WireError::MalformedTlv);
        }
        if let Some(pkid) = self.prekey_id {
            if !writer.append(TLV_PREKEY_ID, &pkid.to_be_bytes()) {
                return Err(WireError::MalformedTlv);
            }
        }
        Ok(writer.into_bytes())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut reader = TlvReader::new(bytes, TlvLengthWidth::TwoBytes);
        let mut recipient_tag: Option<[u8; COURIER_TAG_SIZE]> = None;
        let mut expiry_ms: Option<u64> = None;
        let mut ciphertext: Option<Vec<u8>> = None;
        let mut copies: u8 = 1;
        let mut prekey_id: Option<u32> = None;

        loop {
            match reader.next(false) {
                TlvStep::End => break,
                TlvStep::Malformed => return Err(WireError::MalformedTlv),
                TlvStep::Entry { tag, value } => match tag {
                    TLV_RECIPIENT_TAG => {
                        let t: [u8; COURIER_TAG_SIZE] =
                            value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        recipient_tag = Some(t);
                    }
                    TLV_EXPIRY => {
                        let raw: [u8; 8] = value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        expiry_ms = Some(u64::from_be_bytes(raw));
                    }
                    TLV_CIPHERTEXT => {
                        if value.is_empty() || value.len() > COURIER_MAX_CIPHERTEXT_BYTES {
                            return Err(WireError::MalformedTlv);
                        }
                        ciphertext = Some(value.to_vec());
                    }
                    TLV_COPIES => {
                        if value.len() != 1 {
                            return Err(WireError::MalformedTlv);
                        }
                        copies = value[0];
                    }
                    TLV_PREKEY_ID => {
                        let raw: [u8; 4] = value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        prekey_id = Some(u32::from_be_bytes(raw));
                    }
                    _ => {}
                },
            }
        }

        Ok(Self::new(
            recipient_tag.ok_or(WireError::MissingRequiredField("recipient_tag"))?,
            expiry_ms.ok_or(WireError::MissingRequiredField("expiry_ms"))?,
            ciphertext.ok_or(WireError::MissingRequiredField("ciphertext"))?,
            copies,
            prekey_id,
        ))
    }
}
