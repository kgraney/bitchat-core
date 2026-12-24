//! Wire TLV codecs for Tri-Band Radio signaling carried inside established Noise XX sessions:
//! - `0x23` (`UwbHandshakePayload`): NearbyInteraction discovery token, nonce, and ranging purpose
//! - `0x24` (`WiFiBulkOfferPayload`): single-use P2P Wi-Fi burst rendezvous + ephemeral key
//! - `0x25` (`WiFiBulkAcceptPayload`): responder acceptance or decline reason
//!
//! Matches iOS `TriBandRadioPayloads.swift` byte-for-byte.

use crate::error::WireError;
use crate::tlv::{TlvLengthWidth, TlvReader, TlvStep, TlvWriter};

pub const UWB_HANDSHAKE_VERSION: u8 = 1;
pub const UWB_MAX_DISCOVERY_TOKEN_BYTES: usize = 1024;
pub const UWB_NONCE_BYTES: usize = 16;
pub const UWB_MAX_GROUP_ID_BYTES: usize = 32;

pub const WIFI_BULK_VERSION: u8 = 1;
pub const WIFI_BULK_MAX_TRANSFER_ID_BYTES: usize = 96;
pub const WIFI_BULK_MAX_SERVICE_TOKEN_BYTES: usize = 64;
pub const WIFI_BULK_TRANSFER_KEY_BYTES: usize = 32;
pub const WIFI_BULK_SHA256_BYTES: usize = 32;
pub const WIFI_BULK_MAX_PAYLOAD_BYTES: u32 = 16 * 1024 * 1024;
pub const WIFI_BULK_MAX_FILENAME_HINT_BYTES: usize = 128;

// UWB TLV tags
const UWB_TLV_VERSION: u8 = 0x01;
const UWB_TLV_PURPOSE: u8 = 0x02;
const UWB_TLV_DISCOVERY_TOKEN: u8 = 0x03;
const UWB_TLV_CHALLENGE_NONCE: u8 = 0x04;
const UWB_TLV_GROUP_ID: u8 = 0x05;
const UWB_TLV_TIMESTAMP_MS: u8 = 0x06;
const UWB_TLV_IN_REPLY_TO_NONCE: u8 = 0x07;

// Wi-Fi Bulk Offer TLV tags
const OFFER_TLV_VERSION: u8 = 0x01;
const OFFER_TLV_TRANSFER_ID: u8 = 0x02;
const OFFER_TLV_SERVICE_TOKEN: u8 = 0x03;
const OFFER_TLV_PORT: u8 = 0x04;
const OFFER_TLV_TRANSPORT_KIND: u8 = 0x05;
const OFFER_TLV_PAYLOAD_SIZE: u8 = 0x06;
const OFFER_TLV_PAYLOAD_SHA256: u8 = 0x07;
const OFFER_TLV_TRANSFER_KEY: u8 = 0x08;
const OFFER_TLV_FILENAME_HINT: u8 = 0x09;

// Wi-Fi Bulk Accept TLV tags
const ACCEPT_TLV_VERSION: u8 = 0x01;
const ACCEPT_TLV_TRANSFER_ID: u8 = 0x02;
const ACCEPT_TLV_ACCEPTED: u8 = 0x03;
const ACCEPT_TLV_SELECTED_TRANSPORT_KIND: u8 = 0x04;
const ACCEPT_TLV_DECLINE_REASON: u8 = 0x05;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UwbRangingPurpose {
    CrewRadar = 0x01,
    ProximityVerify = 0x02,
    Stop = 0x03,
}

impl UwbRangingPurpose {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::CrewRadar),
            0x02 => Some(Self::ProximityVerify),
            0x03 => Some(Self::Stop),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Authenticated UWB handshake payload carried inside Noise payload `0x23`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UwbHandshakePayload {
    pub version: u8,
    pub purpose: UwbRangingPurpose,
    pub discovery_token_data: Vec<u8>,
    pub challenge_nonce: Option<[u8; UWB_NONCE_BYTES]>,
    pub in_reply_to_nonce: Option<[u8; UWB_NONCE_BYTES]>,
    pub group_id: Option<Vec<u8>>,
    pub timestamp_ms: u64,
}

impl UwbHandshakePayload {
    pub fn validate(&self) -> Result<(), WireError> {
        if self.version != UWB_HANDSHAKE_VERSION {
            return Err(WireError::InvalidVersion(self.version));
        }
        if self.discovery_token_data.len() > UWB_MAX_DISCOVERY_TOKEN_BYTES {
            return Err(WireError::InvalidPayload("UWB discovery token too large"));
        }
        if self.purpose != UwbRangingPurpose::Stop && self.discovery_token_data.is_empty() {
            return Err(WireError::MissingRequiredField("discovery_token"));
        }
        if let Some(ref gid) = self.group_id {
            if gid.is_empty() || gid.len() > UWB_MAX_GROUP_ID_BYTES {
                return Err(WireError::InvalidPayload("invalid UWB group_id length"));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let mut w = TlvWriter::with_capacity(
            TlvLengthWidth::TwoBytes,
            self.discovery_token_data.len() + 84,
        );
        w.append(UWB_TLV_VERSION, &[self.version]);
        w.append(UWB_TLV_PURPOSE, &[self.purpose.as_u8()]);
        if !self.discovery_token_data.is_empty() {
            w.append(UWB_TLV_DISCOVERY_TOKEN, &self.discovery_token_data);
        }
        if let Some(ref nonce) = self.challenge_nonce {
            w.append(UWB_TLV_CHALLENGE_NONCE, nonce);
        }
        if let Some(ref gid) = self.group_id {
            w.append(UWB_TLV_GROUP_ID, gid);
        }
        w.append(UWB_TLV_TIMESTAMP_MS, &self.timestamp_ms.to_be_bytes());
        if let Some(ref reply) = self.in_reply_to_nonce {
            w.append(UWB_TLV_IN_REPLY_TO_NONCE, reply);
        }
        Ok(w.into_bytes())
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        if data.is_empty() || data.len() > UWB_MAX_DISCOVERY_TOKEN_BYTES + 256 {
            return Err(WireError::MalformedTlv);
        }
        let mut reader = TlvReader::new(data, TlvLengthWidth::TwoBytes);
        let mut version: Option<u8> = None;
        let mut purpose: Option<UwbRangingPurpose> = None;
        let mut discovery_token_data: Vec<u8> = Vec::new();
        let mut challenge_nonce: Option<[u8; UWB_NONCE_BYTES]> = None;
        let mut in_reply_to_nonce: Option<[u8; UWB_NONCE_BYTES]> = None;
        let mut group_id: Option<Vec<u8>> = None;
        let mut timestamp_ms: Option<u64> = None;

        loop {
            match reader.next(false) {
                TlvStep::End => break,
                TlvStep::Malformed => return Err(WireError::MalformedTlv),
                TlvStep::Entry { tag, value } => match tag {
                    UWB_TLV_VERSION => {
                        if value.len() != 1 {
                            return Err(WireError::MalformedTlv);
                        }
                        version = Some(value[0]);
                    }
                    UWB_TLV_PURPOSE => {
                        if value.len() != 1 {
                            return Err(WireError::MalformedTlv);
                        }
                        purpose = Some(
                            UwbRangingPurpose::from_u8(value[0]).ok_or(WireError::MalformedTlv)?,
                        );
                    }
                    UWB_TLV_DISCOVERY_TOKEN => {
                        if value.len() > UWB_MAX_DISCOVERY_TOKEN_BYTES {
                            return Err(WireError::MalformedTlv);
                        }
                        discovery_token_data = value.to_vec();
                    }
                    UWB_TLV_CHALLENGE_NONCE => {
                        let arr: [u8; UWB_NONCE_BYTES] =
                            value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        challenge_nonce = Some(arr);
                    }
                    UWB_TLV_IN_REPLY_TO_NONCE => {
                        let arr: [u8; UWB_NONCE_BYTES] =
                            value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        in_reply_to_nonce = Some(arr);
                    }
                    UWB_TLV_GROUP_ID => {
                        if value.is_empty() || value.len() > UWB_MAX_GROUP_ID_BYTES {
                            return Err(WireError::MalformedTlv);
                        }
                        group_id = Some(value.to_vec());
                    }
                    UWB_TLV_TIMESTAMP_MS => {
                        let arr: [u8; 8] = value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        timestamp_ms = Some(u64::from_be_bytes(arr));
                    }
                    _ => {} // Forward-compatible unknown TLV skip
                },
            }
        }

        let out = Self {
            version: version.ok_or(WireError::MissingRequiredField("version"))?,
            purpose: purpose.ok_or(WireError::MissingRequiredField("purpose"))?,
            discovery_token_data,
            challenge_nonce,
            in_reply_to_nonce,
            group_id,
            timestamp_ms: timestamp_ms.ok_or(WireError::MissingRequiredField("timestamp_ms"))?,
        };
        out.validate()?;
        Ok(out)
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WiFiBulkTransportKind {
    WifiAware = 0x01,
    AwdlBonjour = 0x02,
}

impl WiFiBulkTransportKind {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::WifiAware),
            0x02 => Some(Self::AwdlBonjour),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WiFiBulkDeclineReason {
    Disabled = 0x01,
    Busy = 0x02,
    PayloadTooLarge = 0x03,
    TransportUnavailable = 0x04,
    RejectedByPolicy = 0x05,
}

impl WiFiBulkDeclineReason {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::Disabled),
            0x02 => Some(Self::Busy),
            0x03 => Some(Self::PayloadTooLarge),
            0x04 => Some(Self::TransportUnavailable),
            0x05 => Some(Self::RejectedByPolicy),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// P2P Wi-Fi bulk transfer offer carried inside Noise payload `0x24`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WiFiBulkOfferPayload {
    pub version: u8,
    pub transfer_id: String,
    pub service_token: String,
    pub port: u16,
    pub transport_kind: WiFiBulkTransportKind,
    pub payload_size: u32,
    pub payload_sha256: [u8; WIFI_BULK_SHA256_BYTES],
    pub transfer_key: [u8; WIFI_BULK_TRANSFER_KEY_BYTES],
    pub filename_hint: Option<String>,
}

impl WiFiBulkOfferPayload {
    pub fn validate(&self) -> Result<(), WireError> {
        if self.version != WIFI_BULK_VERSION {
            return Err(WireError::InvalidVersion(self.version));
        }
        if self.transfer_id.is_empty() || self.transfer_id.len() > WIFI_BULK_MAX_TRANSFER_ID_BYTES {
            return Err(WireError::InvalidPayload("invalid transfer_id length"));
        }
        if self.service_token.is_empty()
            || self.service_token.len() > WIFI_BULK_MAX_SERVICE_TOKEN_BYTES
        {
            return Err(WireError::InvalidPayload("invalid service_token length"));
        }
        if self.payload_size == 0 || self.payload_size > WIFI_BULK_MAX_PAYLOAD_BYTES {
            return Err(WireError::InvalidPayload("invalid payload_size"));
        }
        if let Some(ref hint) = self.filename_hint {
            if hint.len() > WIFI_BULK_MAX_FILENAME_HINT_BYTES {
                return Err(WireError::InvalidPayload("filename_hint too large"));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let mut w = TlvWriter::with_capacity(TlvLengthWidth::TwoBytes, 256);
        w.append(OFFER_TLV_VERSION, &[self.version]);
        w.append(OFFER_TLV_TRANSFER_ID, self.transfer_id.as_bytes());
        w.append(OFFER_TLV_SERVICE_TOKEN, self.service_token.as_bytes());
        w.append(OFFER_TLV_PORT, &self.port.to_be_bytes());
        w.append(OFFER_TLV_TRANSPORT_KIND, &[self.transport_kind.as_u8()]);
        w.append(OFFER_TLV_PAYLOAD_SIZE, &self.payload_size.to_be_bytes());
        w.append(OFFER_TLV_PAYLOAD_SHA256, &self.payload_sha256);
        w.append(OFFER_TLV_TRANSFER_KEY, &self.transfer_key);
        if let Some(ref hint) = self.filename_hint {
            if !hint.is_empty() {
                w.append(OFFER_TLV_FILENAME_HINT, hint.as_bytes());
            }
        }
        Ok(w.into_bytes())
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        if data.is_empty() || data.len() > 1024 {
            return Err(WireError::MalformedTlv);
        }
        let mut reader = TlvReader::new(data, TlvLengthWidth::TwoBytes);
        let mut version: Option<u8> = None;
        let mut transfer_id: Option<String> = None;
        let mut service_token: Option<String> = None;
        let mut port: u16 = 0;
        let mut transport_kind: Option<WiFiBulkTransportKind> = None;
        let mut payload_size: Option<u32> = None;
        let mut payload_sha256: Option<[u8; 32]> = None;
        let mut transfer_key: Option<[u8; 32]> = None;
        let mut filename_hint: Option<String> = None;

        loop {
            match reader.next(false) {
                TlvStep::End => break,
                TlvStep::Malformed => return Err(WireError::MalformedTlv),
                TlvStep::Entry { tag, value } => match tag {
                    OFFER_TLV_VERSION => {
                        if value.len() != 1 {
                            return Err(WireError::MalformedTlv);
                        }
                        version = Some(value[0]);
                    }
                    OFFER_TLV_TRANSFER_ID => {
                        transfer_id = Some(
                            std::str::from_utf8(value)
                                .map_err(|_| WireError::InvalidPayload("invalid UTF-8"))?
                                .to_string(),
                        );
                    }
                    OFFER_TLV_SERVICE_TOKEN => {
                        service_token = Some(
                            std::str::from_utf8(value)
                                .map_err(|_| WireError::InvalidPayload("invalid UTF-8"))?
                                .to_string(),
                        );
                    }
                    OFFER_TLV_PORT => {
                        let arr: [u8; 2] = value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        port = u16::from_be_bytes(arr);
                    }
                    OFFER_TLV_TRANSPORT_KIND => {
                        if value.len() != 1 {
                            return Err(WireError::MalformedTlv);
                        }
                        transport_kind = Some(
                            WiFiBulkTransportKind::from_u8(value[0])
                                .ok_or(WireError::MalformedTlv)?,
                        );
                    }
                    OFFER_TLV_PAYLOAD_SIZE => {
                        let arr: [u8; 4] = value.try_into().map_err(|_| WireError::MalformedTlv)?;
                        payload_size = Some(u32::from_be_bytes(arr));
                    }
                    OFFER_TLV_PAYLOAD_SHA256 => {
                        payload_sha256 =
                            Some(value.try_into().map_err(|_| WireError::MalformedTlv)?);
                    }
                    OFFER_TLV_TRANSFER_KEY => {
                        transfer_key = Some(value.try_into().map_err(|_| WireError::MalformedTlv)?);
                    }
                    OFFER_TLV_FILENAME_HINT => {
                        filename_hint = Some(
                            std::str::from_utf8(value)
                                .map_err(|_| WireError::InvalidPayload("invalid UTF-8"))?
                                .to_string(),
                        );
                    }
                    _ => {}
                },
            }
        }

        let out = Self {
            version: version.ok_or(WireError::MissingRequiredField("version"))?,
            transfer_id: transfer_id.ok_or(WireError::MissingRequiredField("transfer_id"))?,
            service_token: service_token.ok_or(WireError::MissingRequiredField("service_token"))?,
            port,
            transport_kind: transport_kind
                .ok_or(WireError::MissingRequiredField("transport_kind"))?,
            payload_size: payload_size.ok_or(WireError::MissingRequiredField("payload_size"))?,
            payload_sha256: payload_sha256
                .ok_or(WireError::MissingRequiredField("payload_sha256"))?,
            transfer_key: transfer_key.ok_or(WireError::MissingRequiredField("transfer_key"))?,
            filename_hint,
        };
        out.validate()?;
        Ok(out)
    }
}

/// P2P Wi-Fi bulk transfer accept/decline response carried inside Noise payload `0x25`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WiFiBulkAcceptPayload {
    pub version: u8,
    pub transfer_id: String,
    pub accepted: bool,
    pub selected_transport_kind: Option<WiFiBulkTransportKind>,
    pub decline_reason: Option<WiFiBulkDeclineReason>,
}

impl WiFiBulkAcceptPayload {
    pub fn validate(&self) -> Result<(), WireError> {
        if self.version != WIFI_BULK_VERSION {
            return Err(WireError::InvalidVersion(self.version));
        }
        if self.transfer_id.is_empty() || self.transfer_id.len() > WIFI_BULK_MAX_TRANSFER_ID_BYTES {
            return Err(WireError::InvalidPayload("invalid transfer_id length"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let mut w = TlvWriter::with_capacity(TlvLengthWidth::TwoBytes, 128);
        w.append(ACCEPT_TLV_VERSION, &[self.version]);
        w.append(ACCEPT_TLV_TRANSFER_ID, self.transfer_id.as_bytes());
        w.append(ACCEPT_TLV_ACCEPTED, &[u8::from(self.accepted)]);
        if let Some(kind) = self.selected_transport_kind {
            w.append(ACCEPT_TLV_SELECTED_TRANSPORT_KIND, &[kind.as_u8()]);
        }
        if let Some(reason) = self.decline_reason {
            w.append(ACCEPT_TLV_DECLINE_REASON, &[reason.as_u8()]);
        }
        Ok(w.into_bytes())
    }

    pub fn decode(data: &[u8]) -> Result<Self, WireError> {
        if data.is_empty() || data.len() > 256 {
            return Err(WireError::MalformedTlv);
        }
        let mut reader = TlvReader::new(data, TlvLengthWidth::TwoBytes);
        let mut version: Option<u8> = None;
        let mut transfer_id: Option<String> = None;
        let mut accepted: Option<bool> = None;
        let mut selected_transport_kind: Option<WiFiBulkTransportKind> = None;
        let mut decline_reason: Option<WiFiBulkDeclineReason> = None;

        loop {
            match reader.next(false) {
                TlvStep::End => break,
                TlvStep::Malformed => return Err(WireError::MalformedTlv),
                TlvStep::Entry { tag, value } => match tag {
                    ACCEPT_TLV_VERSION => {
                        if value.len() != 1 {
                            return Err(WireError::MalformedTlv);
                        }
                        version = Some(value[0]);
                    }
                    ACCEPT_TLV_TRANSFER_ID => {
                        transfer_id = Some(
                            std::str::from_utf8(value)
                                .map_err(|_| WireError::InvalidPayload("invalid UTF-8"))?
                                .to_string(),
                        );
                    }
                    ACCEPT_TLV_ACCEPTED => {
                        if value.len() != 1 || value[0] > 1 {
                            return Err(WireError::MalformedTlv);
                        }
                        accepted = Some(value[0] == 1);
                    }
                    ACCEPT_TLV_SELECTED_TRANSPORT_KIND => {
                        if value.len() != 1 {
                            return Err(WireError::MalformedTlv);
                        }
                        selected_transport_kind = Some(
                            WiFiBulkTransportKind::from_u8(value[0])
                                .ok_or(WireError::MalformedTlv)?,
                        );
                    }
                    ACCEPT_TLV_DECLINE_REASON => {
                        if value.len() != 1 {
                            return Err(WireError::MalformedTlv);
                        }
                        decline_reason = Some(
                            WiFiBulkDeclineReason::from_u8(value[0])
                                .ok_or(WireError::MalformedTlv)?,
                        );
                    }
                    _ => {}
                },
            }
        }

        let out = Self {
            version: version.ok_or(WireError::MissingRequiredField("version"))?,
            transfer_id: transfer_id.ok_or(WireError::MissingRequiredField("transfer_id"))?,
            accepted: accepted.ok_or(WireError::MissingRequiredField("accepted"))?,
            selected_transport_kind,
            decline_reason,
        };
        out.validate()?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uwb_and_wifi_bulk_tlv_roundtrips() {
        let uwb = UwbHandshakePayload {
            version: UWB_HANDSHAKE_VERSION,
            purpose: UwbRangingPurpose::ProximityVerify,
            discovery_token_data: vec![0xDE, 0xAD, 0xBE, 0xEF],
            challenge_nonce: Some([0x11; 16]),
            in_reply_to_nonce: Some([0x22; 16]),
            group_id: None,
            timestamp_ms: 1_750_000_000_000,
        };
        let encoded = uwb.encode().unwrap();
        assert_eq!(UwbHandshakePayload::decode(&encoded).unwrap(), uwb);

        let offer = WiFiBulkOfferPayload {
            version: WIFI_BULK_VERSION,
            transfer_id: "tx-1".into(),
            service_token: "tok-rand-128".into(),
            port: 49152,
            transport_kind: WiFiBulkTransportKind::AwdlBonjour,
            payload_size: 65_536,
            payload_sha256: [0xAA; 32],
            transfer_key: [0xBB; 32],
            filename_hint: Some("photo.jpg".into()),
        };
        let offer_enc = offer.encode().unwrap();
        assert_eq!(WiFiBulkOfferPayload::decode(&offer_enc).unwrap(), offer);

        let accept = WiFiBulkAcceptPayload {
            version: WIFI_BULK_VERSION,
            transfer_id: "tx-1".into(),
            accepted: false,
            selected_transport_kind: None,
            decline_reason: Some(WiFiBulkDeclineReason::RejectedByPolicy),
        };
        let accept_enc = accept.encode().unwrap();
        assert_eq!(WiFiBulkAcceptPayload::decode(&accept_enc).unwrap(), accept);
    }
}
