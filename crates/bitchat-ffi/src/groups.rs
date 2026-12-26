//! UniFFI bindings for BitChat Private Groups & Crews (wire codecs, crypto, Crew telemetry,
//! and epoch-safety state transition validation).

use std::sync::Mutex;

use bitchat_crypto as crypto;
use bitchat_nostr as nostr;
use bitchat_protocol as protocol;
use bitchat_wire as wire;

use crate::nostr::NostrError;
use crate::WireError;

// ---------------------------------------------------------------------------
// Error & Enums
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum GroupCryptoError {
    #[error("malformed group payload")]
    MalformedPayload,
    #[error("group message signing failed")]
    SigningFailed,
    #[error("group message sealing failed")]
    SealFailed,
    #[error("group message decryption failed")]
    DecryptionFailed,
    #[error("bad group sender signature")]
    BadSenderSignature,
}

impl From<crypto::GroupCryptoError> for GroupCryptoError {
    fn from(e: crypto::GroupCryptoError) -> Self {
        match e {
            crypto::GroupCryptoError::MalformedPayload => Self::MalformedPayload,
            crypto::GroupCryptoError::SigningFailed => Self::SigningFailed,
            crypto::GroupCryptoError::SealFailed => Self::SealFailed,
            crypto::GroupCryptoError::DecryptionFailed => Self::DecryptionFailed,
            crypto::GroupCryptoError::BadSenderSignature => Self::BadSenderSignature,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CrewCheckInStatus {
    Safe,
    Moving,
    AtMeetup,
    NeedHelp,
    Sos,
}

impl From<wire::CrewCheckInStatus> for CrewCheckInStatus {
    fn from(s: wire::CrewCheckInStatus) -> Self {
        match s {
            wire::CrewCheckInStatus::Safe => Self::Safe,
            wire::CrewCheckInStatus::Moving => Self::Moving,
            wire::CrewCheckInStatus::AtMeetup => Self::AtMeetup,
            wire::CrewCheckInStatus::NeedHelp => Self::NeedHelp,
            wire::CrewCheckInStatus::Sos => Self::Sos,
        }
    }
}

impl From<CrewCheckInStatus> for wire::CrewCheckInStatus {
    fn from(s: CrewCheckInStatus) -> Self {
        match s {
            CrewCheckInStatus::Safe => Self::Safe,
            CrewCheckInStatus::Moving => Self::Moving,
            CrewCheckInStatus::AtMeetup => Self::AtMeetup,
            CrewCheckInStatus::NeedHelp => Self::NeedHelp,
            CrewCheckInStatus::Sos => Self::Sos,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CrewCardinal {
    N,
    NE,
    E,
    SE,
    S,
    SW,
    W,
    NW,
}

impl From<wire::CrewCardinal> for CrewCardinal {
    fn from(c: wire::CrewCardinal) -> Self {
        match c {
            wire::CrewCardinal::N => Self::N,
            wire::CrewCardinal::NE => Self::NE,
            wire::CrewCardinal::E => Self::E,
            wire::CrewCardinal::SE => Self::SE,
            wire::CrewCardinal::S => Self::S,
            wire::CrewCardinal::SW => Self::SW,
            wire::CrewCardinal::W => Self::W,
            wire::CrewCardinal::NW => Self::NW,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum GroupStateTransitionDecision {
    Accept,
    RejectWrongCreator,
    RejectEpochOutOfRange,
    RejectLosingTieBreak,
    RejectDepartedReplay,
}

impl From<crypto::GroupStateTransitionDecision> for GroupStateTransitionDecision {
    fn from(d: crypto::GroupStateTransitionDecision) -> Self {
        match d {
            crypto::GroupStateTransitionDecision::Accept => Self::Accept,
            crypto::GroupStateTransitionDecision::RejectWrongCreator => Self::RejectWrongCreator,
            crypto::GroupStateTransitionDecision::RejectEpochOutOfRange => {
                Self::RejectEpochOutOfRange
            }
            crypto::GroupStateTransitionDecision::RejectLosingTieBreak => {
                Self::RejectLosingTieBreak
            }
            crypto::GroupStateTransitionDecision::RejectDepartedReplay => {
                Self::RejectDepartedReplay
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupTlvField {
    pub field_type: u8,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupMember {
    pub fingerprint: String,
    pub signing_key: Vec<u8>,
    pub nickname: String,
    pub nostr_pubkey_hex: Option<String>,
}

impl TryFrom<GroupMember> for wire::GroupMember {
    type Error = GroupCryptoError;
    fn try_from(m: GroupMember) -> Result<Self, Self::Error> {
        let signing_key: [u8; 32] = m
            .signing_key
            .try_into()
            .map_err(|_| GroupCryptoError::MalformedPayload)?;
        Ok(Self {
            fingerprint: m.fingerprint,
            signing_key,
            nickname: m.nickname,
            nostr_pubkey_hex: m.nostr_pubkey_hex,
        })
    }
}

impl From<wire::GroupMember> for GroupMember {
    fn from(m: wire::GroupMember) -> Self {
        Self {
            fingerprint: m.fingerprint,
            signing_key: m.signing_key.to_vec(),
            nickname: m.nickname,
            nostr_pubkey_hex: m.nostr_pubkey_hex,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BitchatGroup {
    pub group_id: Vec<u8>,
    pub name: String,
    pub epoch: u32,
    pub members: Vec<GroupMember>,
    pub creator_fingerprint: String,
    pub admin_fingerprints: Vec<String>,
    pub crew_mode_enabled: bool,
}

impl TryFrom<BitchatGroup> for wire::BitchatGroup {
    type Error = GroupCryptoError;
    fn try_from(g: BitchatGroup) -> Result<Self, Self::Error> {
        let group_id: [u8; wire::GROUP_ID_LENGTH] = g
            .group_id
            .try_into()
            .map_err(|_| GroupCryptoError::MalformedPayload)?;
        let members = g
            .members
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            group_id,
            name: g.name,
            epoch: g.epoch,
            members,
            creator_fingerprint: g.creator_fingerprint,
            admin_fingerprints: g.admin_fingerprints,
            crew_mode_enabled: g.crew_mode_enabled,
        })
    }
}

impl From<wire::BitchatGroup> for BitchatGroup {
    fn from(g: wire::BitchatGroup) -> Self {
        Self {
            group_id: g.group_id.to_vec(),
            name: g.name,
            epoch: g.epoch,
            members: g.members.into_iter().map(Into::into).collect(),
            creator_fingerprint: g.creator_fingerprint,
            admin_fingerprints: g.admin_fingerprints,
            crew_mode_enabled: g.crew_mode_enabled,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupMessageEnvelope {
    pub group_id: Vec<u8>,
    pub epoch: u32,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub is_silent_telemetry: bool,
}

impl TryFrom<GroupMessageEnvelope> for wire::GroupMessageEnvelope {
    type Error = GroupCryptoError;
    fn try_from(e: GroupMessageEnvelope) -> Result<Self, Self::Error> {
        let group_id: [u8; wire::GROUP_ID_LENGTH] = e
            .group_id
            .try_into()
            .map_err(|_| GroupCryptoError::MalformedPayload)?;
        let nonce: [u8; 12] = e
            .nonce
            .try_into()
            .map_err(|_| GroupCryptoError::MalformedPayload)?;
        Ok(Self {
            group_id,
            epoch: e.epoch,
            nonce,
            ciphertext: e.ciphertext,
            is_silent_telemetry: e.is_silent_telemetry,
        })
    }
}

impl From<wire::GroupMessageEnvelope> for GroupMessageEnvelope {
    fn from(e: wire::GroupMessageEnvelope) -> Self {
        Self {
            group_id: e.group_id.to_vec(),
            epoch: e.epoch,
            nonce: e.nonce.to_vec(),
            ciphertext: e.ciphertext,
            is_silent_telemetry: e.is_silent_telemetry,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct CrewLocationBeacon {
    pub latitude_microdegrees: i32,
    pub longitude_microdegrees: i32,
    pub accuracy_meters: u16,
    pub heading_degrees: Option<u16>,
    pub battery_percent: Option<u8>,
    pub ttl_seconds: u16,
}

impl From<wire::CrewLocationBeacon> for CrewLocationBeacon {
    fn from(b: wire::CrewLocationBeacon) -> Self {
        Self {
            latitude_microdegrees: b.latitude_microdegrees,
            longitude_microdegrees: b.longitude_microdegrees,
            accuracy_meters: b.accuracy_meters,
            heading_degrees: b.heading_degrees,
            battery_percent: b.battery_percent,
            ttl_seconds: b.ttl_seconds,
        }
    }
}

impl From<CrewLocationBeacon> for wire::CrewLocationBeacon {
    fn from(b: CrewLocationBeacon) -> Self {
        Self {
            latitude_microdegrees: b.latitude_microdegrees,
            longitude_microdegrees: b.longitude_microdegrees,
            accuracy_meters: b.accuracy_meters,
            heading_degrees: b.heading_degrees,
            battery_percent: b.battery_percent,
            ttl_seconds: b.ttl_seconds,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct CrewCheckInPayload {
    pub status: CrewCheckInStatus,
    pub battery_percent: Option<u8>,
}

impl From<wire::CrewCheckInPayload> for CrewCheckInPayload {
    fn from(c: wire::CrewCheckInPayload) -> Self {
        Self {
            status: c.status.into(),
            battery_percent: c.battery_percent,
        }
    }
}

impl From<CrewCheckInPayload> for wire::CrewCheckInPayload {
    fn from(c: CrewCheckInPayload) -> Self {
        Self {
            status: c.status.into(),
            battery_percent: c.battery_percent,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct CrewTelemetry {
    pub location: Option<CrewLocationBeacon>,
    pub check_in: Option<CrewCheckInPayload>,
}

impl From<wire::CrewTelemetry> for CrewTelemetry {
    fn from(t: wire::CrewTelemetry) -> Self {
        Self {
            location: t.location.map(Into::into),
            check_in: t.check_in.map(Into::into),
        }
    }
}

impl TryFrom<CrewTelemetry> for wire::CrewTelemetry {
    type Error = GroupCryptoError;
    fn try_from(t: CrewTelemetry) -> Result<Self, Self::Error> {
        wire::CrewTelemetry::new(t.location.map(Into::into), t.check_in.map(Into::into))
            .ok_or(GroupCryptoError::MalformedPayload)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct CrewRelativeVector {
    pub distance_meters: f64,
    pub bearing_degrees: f64,
    pub cardinal: CrewCardinal,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SignedNostrBinding {
    pub nostr_pubkey: Vec<u8>,
    pub ed25519_signature: Vec<u8>,
    pub schnorr_signature: Vec<u8>,
}

impl TryFrom<SignedNostrBinding> for crypto::SignedNostrBinding {
    type Error = GroupCryptoError;
    fn try_from(b: SignedNostrBinding) -> Result<Self, Self::Error> {
        Ok(Self {
            nostr_pubkey: b
                .nostr_pubkey
                .try_into()
                .map_err(|_| GroupCryptoError::MalformedPayload)?,
            ed25519_signature: b
                .ed25519_signature
                .try_into()
                .map_err(|_| GroupCryptoError::MalformedPayload)?,
            schnorr_signature: b
                .schnorr_signature
                .try_into()
                .map_err(|_| GroupCryptoError::MalformedPayload)?,
        })
    }
}

impl From<crypto::SignedNostrBinding> for SignedNostrBinding {
    fn from(b: crypto::SignedNostrBinding) -> Self {
        Self {
            nostr_pubkey: b.nostr_pubkey.to_vec(),
            ed25519_signature: b.ed25519_signature.to_vec(),
            schnorr_signature: b.schnorr_signature.to_vec(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupMessagePlaintext {
    pub message_id: String,
    pub sender_signing_key: Vec<u8>,
    pub sender_nickname: String,
    pub timestamp_ms: i64,
    pub content: String,
    pub sender_nostr_pubkey_hex: Option<String>,
    pub crew: Option<CrewTelemetry>,
}

impl From<crypto::GroupMessagePlaintext> for GroupMessagePlaintext {
    fn from(p: crypto::GroupMessagePlaintext) -> Self {
        Self {
            message_id: p.message_id,
            sender_signing_key: p.sender_signing_key.to_vec(),
            sender_nickname: p.sender_nickname,
            timestamp_ms: p.timestamp_ms,
            content: p.content,
            sender_nostr_pubkey_hex: p.sender_nostr_pubkey_hex,
            crew: p.crew.map(Into::into),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupMessageSigningPreimages {
    pub signature_v2_preimage: Vec<u8>,
    pub legacy_v1_preimage: Vec<u8>,
    pub crew_telemetry_preimage: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupStateSigningPreimages {
    pub signature_v3_preimage: Vec<u8>,
    pub legacy_preimage: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupStatePayload {
    pub group: BitchatGroup,
    pub key: Vec<u8>,
    pub signer_fingerprint: String,
    pub ios_legacy_signature: Option<Vec<u8>>,
    pub signature: Vec<u8>,
}

impl TryFrom<GroupStatePayload> for wire::GroupStatePayload {
    type Error = GroupCryptoError;
    fn try_from(s: GroupStatePayload) -> Result<Self, Self::Error> {
        let group: wire::BitchatGroup = s.group.try_into()?;
        let key: [u8; wire::GROUP_KEY_LENGTH] = s
            .key
            .try_into()
            .map_err(|_| GroupCryptoError::MalformedPayload)?;
        let signature: [u8; 64] = s
            .signature
            .try_into()
            .map_err(|_| GroupCryptoError::MalformedPayload)?;
        let ios_legacy_signature: Option<[u8; 64]> = match s.ios_legacy_signature {
            Some(b) => Some(
                b.try_into()
                    .map_err(|_| GroupCryptoError::MalformedPayload)?,
            ),
            None => None,
        };
        Ok(Self {
            group,
            key,
            signer_fingerprint: s.signer_fingerprint,
            ios_legacy_signature,
            signature,
        })
    }
}

impl From<wire::GroupStatePayload> for GroupStatePayload {
    fn from(s: wire::GroupStatePayload) -> Self {
        Self {
            group: s.group.into(),
            key: s.key.to_vec(),
            signer_fingerprint: s.signer_fingerprint,
            ios_legacy_signature: s.ios_legacy_signature.map(|a| a.to_vec()),
            signature: s.signature.to_vec(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupKeySyncRequest {
    pub group_id: Vec<u8>,
    pub current_epoch: u32,
    pub observed_epoch: u32,
    pub requester_fingerprint: String,
    pub timestamp_ms: i64,
    pub signature: Vec<u8>,
}

impl TryFrom<GroupKeySyncRequest> for wire::GroupKeySyncRequest {
    type Error = GroupCryptoError;
    fn try_from(r: GroupKeySyncRequest) -> Result<Self, Self::Error> {
        Ok(Self {
            group_id: r
                .group_id
                .try_into()
                .map_err(|_| GroupCryptoError::MalformedPayload)?,
            current_epoch: r.current_epoch,
            observed_epoch: r.observed_epoch,
            requester_fingerprint: r.requester_fingerprint,
            timestamp_ms: r.timestamp_ms,
            signature: r
                .signature
                .try_into()
                .map_err(|_| GroupCryptoError::MalformedPayload)?,
        })
    }
}

impl From<wire::GroupKeySyncRequest> for GroupKeySyncRequest {
    fn from(r: wire::GroupKeySyncRequest) -> Self {
        Self {
            group_id: r.group_id.to_vec(),
            current_epoch: r.current_epoch,
            observed_epoch: r.observed_epoch,
            requester_fingerprint: r.requester_fingerprint,
            timestamp_ms: r.timestamp_ms,
            signature: r.signature.to_vec(),
        }
    }
}

// ---------------------------------------------------------------------------
// Exported Wire & Crew Functions
// ---------------------------------------------------------------------------

#[uniffi::export]
pub fn group_encode_tlv(fields: Vec<GroupTlvField>) -> Result<Vec<u8>, WireError> {
    let refs: Vec<(u8, &[u8])> = fields
        .iter()
        .map(|f| (f.field_type, f.value.as_slice()))
        .collect();
    wire::encode_group_tlv(&refs).map_err(Into::into)
}

#[uniffi::export]
pub fn group_parse_tlv(data: Vec<u8>) -> Option<Vec<GroupTlvField>> {
    wire::parse_group_tlv(&data).map(|fs| {
        fs.into_iter()
            .map(|f| GroupTlvField {
                field_type: f.field_type,
                value: f.value,
            })
            .collect()
    })
}

#[uniffi::export]
pub fn group_peer_id(group_id: Vec<u8>) -> Option<String> {
    let arr: [u8; wire::GROUP_ID_LENGTH] = group_id.try_into().ok()?;
    Some(wire::group_peer_id(&arr))
}

#[uniffi::export]
pub fn group_id_from_peer_id(peer_id: String) -> Option<Vec<u8>> {
    wire::group_id_from_peer_id(&peer_id).map(|a| a.to_vec())
}

#[uniffi::export]
pub fn group_is_group_peer_id(peer_id: String) -> bool {
    wire::is_group_peer_id(&peer_id)
}

#[uniffi::export]
pub fn group_is_valid_name(name: String) -> bool {
    wire::is_valid_group_name(&name)
}

#[uniffi::export]
pub fn group_is_valid_message_id(message_id: String) -> bool {
    wire::is_valid_group_message_id(&message_id)
}

#[uniffi::export]
pub fn group_encode_roster(members: Vec<GroupMember>) -> Option<Vec<u8>> {
    let inner: Vec<wire::GroupMember> = members
        .into_iter()
        .map(TryInto::try_into)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    wire::encode_group_roster(&inner)
}

#[uniffi::export]
pub fn group_decode_roster(data: Vec<u8>) -> Option<Vec<GroupMember>> {
    wire::decode_group_roster(&data).map(|ms| ms.into_iter().map(Into::into).collect())
}

#[uniffi::export]
pub fn group_encode_envelope(envelope: GroupMessageEnvelope) -> Result<Vec<u8>, WireError> {
    let inner: wire::GroupMessageEnvelope =
        envelope.try_into().map_err(|_| WireError::InvalidPayload {
            reason: "invalid group envelope field sizes".into(),
        })?;
    inner.encode().map_err(Into::into)
}

#[uniffi::export]
pub fn group_decode_envelope(data: Vec<u8>) -> Option<GroupMessageEnvelope> {
    wire::GroupMessageEnvelope::decode(&data).map(Into::into)
}

#[uniffi::export]
pub fn crew_location_from_degrees(
    latitude: f64,
    longitude: f64,
    accuracy_meters: i32,
    heading_degrees: Option<i32>,
    battery_percent: Option<i32>,
    ttl_seconds: i32,
) -> Option<CrewLocationBeacon> {
    wire::CrewLocationBeacon::from_degrees(
        latitude,
        longitude,
        accuracy_meters,
        heading_degrees,
        battery_percent,
        ttl_seconds,
    )
    .map(Into::into)
}

#[uniffi::export]
pub fn crew_location_encode(beacon: CrewLocationBeacon) -> Vec<u8> {
    wire::CrewLocationBeacon::from(beacon).encode().to_vec()
}

#[uniffi::export]
pub fn crew_location_decode(data: Vec<u8>) -> Option<CrewLocationBeacon> {
    wire::CrewLocationBeacon::decode(&data).map(Into::into)
}

#[uniffi::export]
pub fn crew_checkin_encode(payload: CrewCheckInPayload) -> Vec<u8> {
    wire::CrewCheckInPayload::from(payload).encode().to_vec()
}

#[uniffi::export]
pub fn crew_checkin_decode(data: Vec<u8>) -> Option<CrewCheckInPayload> {
    wire::CrewCheckInPayload::decode(&data).map(Into::into)
}

#[uniffi::export]
pub fn crew_checkin_fallback_text(
    status: CrewCheckInStatus,
    battery_percent: Option<u8>,
) -> String {
    wire::CrewCheckInStatus::from(status).fallback_text(battery_percent)
}

#[uniffi::export]
pub fn crew_relative_vector(
    from_lat: f64,
    from_lon: f64,
    to_lat: f64,
    to_lon: f64,
) -> CrewRelativeVector {
    let v = wire::crew_relative_vector(from_lat, from_lon, to_lat, to_lon);
    CrewRelativeVector {
        distance_meters: v.distance_meters,
        bearing_degrees: v.bearing_degrees,
        cardinal: v.cardinal.into(),
    }
}

// ---------------------------------------------------------------------------
// Exported Crypto, Signing, Verification & State-Transition Functions
// ---------------------------------------------------------------------------

#[uniffi::export]
pub fn group_nostr_binding_content(
    sender_signing_key: Vec<u8>,
    nostr_pubkey: Vec<u8>,
) -> Option<Vec<u8>> {
    let sk: [u8; 32] = sender_signing_key.try_into().ok()?;
    let pk: [u8; 32] = nostr_pubkey.try_into().ok()?;
    Some(wire::group_nostr_binding_content(&sk, &pk))
}

#[uniffi::export]
pub fn group_make_nostr_binding_with_ed25519_sig(
    sender_signing_key: Vec<u8>,
    ed25519_signature: Vec<u8>,
    nostr_private_key: Vec<u8>,
) -> Option<SignedNostrBinding> {
    let sk: [u8; 32] = sender_signing_key.try_into().ok()?;
    let sig: [u8; 64] = ed25519_signature.try_into().ok()?;
    let npk: [u8; 32] = nostr_private_key.try_into().ok()?;
    crypto::make_group_nostr_binding_with_ed25519_sig(&sk, &sig, &npk).map(Into::into)
}

#[uniffi::export]
pub fn group_make_nostr_binding(
    ed25519_seed: Vec<u8>,
    nostr_private_key: Vec<u8>,
) -> Option<SignedNostrBinding> {
    let seed: [u8; 32] = ed25519_seed.try_into().ok()?;
    let npk: [u8; 32] = nostr_private_key.try_into().ok()?;
    crypto::make_group_nostr_binding(&seed, &npk).map(Into::into)
}

#[uniffi::export]
pub fn group_verify_nostr_binding(
    binding: SignedNostrBinding,
    sender_signing_key: Vec<u8>,
) -> bool {
    let Ok(inner): Result<crypto::SignedNostrBinding, _> = binding.try_into() else {
        return false;
    };
    let Ok(sk): Result<[u8; 32], _> = sender_signing_key.try_into() else {
        return false;
    };
    crypto::verify_group_nostr_binding(&inner, &sk)
}

#[uniffi::export]
pub fn group_message_signing_preimages(
    group_id: Vec<u8>,
    epoch: u32,
    message_id: String,
    sender_nickname: String,
    timestamp_ms: i64,
    content: String,
    crew: Option<CrewTelemetry>,
) -> Result<GroupMessageSigningPreimages, GroupCryptoError> {
    let gid: [u8; wire::GROUP_ID_LENGTH] = group_id
        .try_into()
        .map_err(|_| GroupCryptoError::MalformedPayload)?;
    let crew_inner: Option<wire::CrewTelemetry> = match crew {
        Some(c) => Some(c.try_into()?),
        None => None,
    };
    let pre = crypto::group_message_signing_preimages(
        &gid,
        epoch,
        &message_id,
        &sender_nickname,
        timestamp_ms,
        &content,
        crew_inner.as_ref(),
    )?;
    Ok(GroupMessageSigningPreimages {
        signature_v2_preimage: pre.signature_v2_preimage,
        legacy_v1_preimage: pre.legacy_v1_preimage,
        crew_telemetry_preimage: pre.crew_telemetry_preimage,
    })
}

#[uniffi::export]
pub fn group_crew_telemetry_signing_content(
    group_id: Vec<u8>,
    epoch: u32,
    message_id: String,
    timestamp_ms: i64,
    location_bytes: Option<Vec<u8>>,
    check_in_bytes: Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    let gid: [u8; wire::GROUP_ID_LENGTH] = group_id.try_into().ok()?;
    wire::crew_telemetry_signing_content(
        &gid,
        epoch,
        &message_id,
        timestamp_ms,
        location_bytes.as_deref(),
        check_in_bytes.as_deref(),
    )
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn group_seal_message_with_signatures(
    content: String,
    message_id: String,
    sender_nickname: String,
    sender_signing_key: Vec<u8>,
    sender_nostr_binding: Option<SignedNostrBinding>,
    timestamp_ms: i64,
    group_id: Vec<u8>,
    epoch: u32,
    key: Vec<u8>,
    crew: Option<CrewTelemetry>,
    nonce: Option<Vec<u8>>,
    signature_v2: Vec<u8>,
    legacy_signature_v1: Vec<u8>,
    telemetry_signature: Option<Vec<u8>>,
) -> Result<Vec<u8>, GroupCryptoError> {
    let sk: [u8; 32] = sender_signing_key
        .try_into()
        .map_err(|_| GroupCryptoError::MalformedPayload)?;
    let gid: [u8; wire::GROUP_ID_LENGTH] = group_id
        .try_into()
        .map_err(|_| GroupCryptoError::MalformedPayload)?;
    let k: [u8; wire::GROUP_KEY_LENGTH] = key
        .try_into()
        .map_err(|_| GroupCryptoError::MalformedPayload)?;
    let sig_v2: [u8; 64] = signature_v2
        .try_into()
        .map_err(|_| GroupCryptoError::SigningFailed)?;
    let sig_legacy: [u8; 64] = legacy_signature_v1
        .try_into()
        .map_err(|_| GroupCryptoError::SigningFailed)?;
    let sig_tel: Option<[u8; 64]> = match telemetry_signature {
        Some(s) => Some(s.try_into().map_err(|_| GroupCryptoError::SigningFailed)?),
        None => None,
    };
    let nonce_arr: Option<[u8; 12]> = match nonce {
        Some(n) => Some(
            n.try_into()
                .map_err(|_| GroupCryptoError::MalformedPayload)?,
        ),
        None => None,
    };
    let binding_inner: Option<crypto::SignedNostrBinding> = match sender_nostr_binding {
        Some(b) => Some(b.try_into()?),
        None => None,
    };
    let crew_inner: Option<wire::CrewTelemetry> = match crew {
        Some(c) => Some(c.try_into()?),
        None => None,
    };
    crypto::seal_group_message_with_signatures(
        &content,
        &message_id,
        &sender_nickname,
        &sk,
        binding_inner.as_ref(),
        timestamp_ms,
        &gid,
        epoch,
        &k,
        crew_inner.as_ref(),
        nonce_arr.as_ref(),
        &sig_v2,
        &sig_legacy,
        sig_tel.as_ref(),
    )
    .map_err(Into::into)
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn group_seal_message(
    content: String,
    message_id: String,
    sender_nickname: String,
    ed25519_seed: Vec<u8>,
    sender_nostr_binding: Option<SignedNostrBinding>,
    timestamp_ms: i64,
    group_id: Vec<u8>,
    epoch: u32,
    key: Vec<u8>,
    crew: Option<CrewTelemetry>,
    nonce: Option<Vec<u8>>,
) -> Result<Vec<u8>, GroupCryptoError> {
    let seed: [u8; 32] = ed25519_seed
        .try_into()
        .map_err(|_| GroupCryptoError::SigningFailed)?;
    let gid: [u8; wire::GROUP_ID_LENGTH] = group_id
        .try_into()
        .map_err(|_| GroupCryptoError::MalformedPayload)?;
    let k: [u8; wire::GROUP_KEY_LENGTH] = key
        .try_into()
        .map_err(|_| GroupCryptoError::MalformedPayload)?;
    let nonce_arr: Option<[u8; 12]> = match nonce {
        Some(n) => Some(
            n.try_into()
                .map_err(|_| GroupCryptoError::MalformedPayload)?,
        ),
        None => None,
    };
    let binding_inner: Option<crypto::SignedNostrBinding> = match sender_nostr_binding {
        Some(b) => Some(b.try_into()?),
        None => None,
    };
    let crew_inner: Option<wire::CrewTelemetry> = match crew {
        Some(c) => Some(c.try_into()?),
        None => None,
    };
    crypto::seal_group_message(
        &content,
        &message_id,
        &sender_nickname,
        &seed,
        binding_inner.as_ref(),
        timestamp_ms,
        &gid,
        epoch,
        &k,
        crew_inner.as_ref(),
        nonce_arr.as_ref(),
    )
    .map_err(Into::into)
}

#[uniffi::export]
pub fn group_open_message(
    envelope: GroupMessageEnvelope,
    key: Vec<u8>,
) -> Result<GroupMessagePlaintext, GroupCryptoError> {
    let inner_env: wire::GroupMessageEnvelope = envelope.try_into()?;
    let k: [u8; wire::GROUP_KEY_LENGTH] = key
        .try_into()
        .map_err(|_| GroupCryptoError::DecryptionFailed)?;
    crypto::open_group_message(&inner_env, &k)
        .map(Into::into)
        .map_err(Into::into)
}

#[uniffi::export]
pub fn group_state_signing_preimages(
    group: BitchatGroup,
    key: Vec<u8>,
    signer_fingerprint: String,
) -> Option<GroupStateSigningPreimages> {
    let g: wire::BitchatGroup = group.try_into().ok()?;
    let k: [u8; wire::GROUP_KEY_LENGTH] = key.try_into().ok()?;
    let pre = crypto::group_state_signing_preimages(&g, &k, &signer_fingerprint)?;
    Some(GroupStateSigningPreimages {
        signature_v3_preimage: pre.signature_v3_preimage,
        legacy_preimage: pre.legacy_preimage,
    })
}

#[uniffi::export]
pub fn group_encode_state(state: GroupStatePayload) -> Option<Vec<u8>> {
    let inner: wire::GroupStatePayload = state.try_into().ok()?;
    inner.encode()
}

#[uniffi::export]
pub fn group_decode_state(data: Vec<u8>) -> Option<GroupStatePayload> {
    wire::GroupStatePayload::decode(&data).map(Into::into)
}

#[uniffi::export]
pub fn group_verify_state(state: GroupStatePayload, existing: Option<BitchatGroup>) -> bool {
    let Ok(inner): Result<wire::GroupStatePayload, _> = state.try_into() else {
        return false;
    };
    let existing_inner: Option<wire::BitchatGroup> = match existing {
        Some(g) => match g.try_into() {
            Ok(v) => Some(v),
            Err(_) => return false,
        },
        None => None,
    };
    crypto::verify_group_state(&inner, existing_inner.as_ref())
}

#[uniffi::export]
pub fn group_key_sync_signing_content(
    group_id: Vec<u8>,
    current_epoch: u32,
    observed_epoch: u32,
    requester_fingerprint: String,
    timestamp_ms: i64,
) -> Option<Vec<u8>> {
    let gid: [u8; wire::GROUP_ID_LENGTH] = group_id.try_into().ok()?;
    wire::group_key_sync_signing_content(
        &gid,
        current_epoch,
        observed_epoch,
        &requester_fingerprint,
        timestamp_ms,
    )
}

#[uniffi::export]
pub fn group_encode_key_sync_request(request: GroupKeySyncRequest) -> Option<Vec<u8>> {
    let inner: wire::GroupKeySyncRequest = request.try_into().ok()?;
    inner.encode()
}

#[uniffi::export]
pub fn group_decode_key_sync_request(data: Vec<u8>) -> Option<GroupKeySyncRequest> {
    wire::GroupKeySyncRequest::decode(&data).map(Into::into)
}

#[uniffi::export]
pub fn group_verify_key_sync_request(request: GroupKeySyncRequest, signing_key: Vec<u8>) -> bool {
    let Ok(inner): Result<wire::GroupKeySyncRequest, _> = request.try_into() else {
        return false;
    };
    let Ok(sk): Result<[u8; 32], _> = signing_key.try_into() else {
        return false;
    };
    crypto::verify_group_key_sync_request(&inner, &sk)
}

#[uniffi::export]
pub fn group_evaluate_state_transition(
    same_creator: bool,
    incoming_epoch: u32,
    incoming_key: Vec<u8>,
    existing_epoch: Option<u32>,
    existing_key: Option<Vec<u8>>,
    departed_epoch: Option<u32>,
    is_invite: bool,
) -> GroupStateTransitionDecision {
    let Ok(inc_k): Result<[u8; wire::GROUP_KEY_LENGTH], _> = incoming_key.try_into() else {
        return GroupStateTransitionDecision::RejectEpochOutOfRange;
    };
    let ex_k: Option<[u8; wire::GROUP_KEY_LENGTH]> = match existing_key {
        Some(b) => match b.try_into() {
            Ok(arr) => Some(arr),
            Err(_) => return GroupStateTransitionDecision::RejectEpochOutOfRange,
        },
        None => None,
    };
    crypto::evaluate_group_state_transition(
        same_creator,
        incoming_epoch,
        &inc_k,
        existing_epoch,
        ex_k.as_ref(),
        departed_epoch,
        is_invite,
    )
    .into()
}

// ---------------------------------------------------------------------------
// Groups & Crews Inbox Buffering, Outbox Queue & Key Delivery State Machines
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupPendingEpoch {
    pub conversation_id: String,
    pub newest_epoch: u32,
}

impl From<protocol::GroupPendingEpoch> for GroupPendingEpoch {
    fn from(p: protocol::GroupPendingEpoch) -> Self {
        Self {
            conversation_id: p.conversation_id,
            newest_epoch: p.newest_epoch,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupStateAcceptedPlan {
    pub ready_payloads: Vec<Vec<u8>>,
    pub next_retry_at_ms: Option<u64>,
}

impl From<protocol::GroupStateAcceptedPlan> for GroupStateAcceptedPlan {
    fn from(p: protocol::GroupStateAcceptedPlan) -> Self {
        Self {
            ready_payloads: p.ready_payloads,
            next_retry_at_ms: p.next_retry_at_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupDueKeyRetries {
    pub due: Vec<GroupPendingEpoch>,
    pub next_retry_at_ms: Option<u64>,
}

impl From<protocol::GroupDueKeyRetries> for GroupDueKeyRetries {
    fn from(d: protocol::GroupDueKeyRetries) -> Self {
        Self {
            due: d.due.into_iter().map(Into::into).collect(),
            next_retry_at_ms: d.next_retry_at_ms,
        }
    }
}

#[derive(uniffi::Object)]
pub struct GroupInboxBuffer {
    inner: Mutex<protocol::GroupInboxBuffer>,
}

#[uniffi::export]
impl GroupInboxBuffer {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(protocol::GroupInboxBuffer::new()),
        }
    }

    pub fn enqueue_awaiting_invite(
        &self,
        conversation_id: String,
        epoch: u32,
        payload: Vec<u8>,
        now_ms: u64,
    ) -> bool {
        self.inner
            .lock()
            .unwrap()
            .enqueue_awaiting_invite(conversation_id, epoch, payload, now_ms)
    }

    pub fn enqueue_awaiting_key(
        &self,
        conversation_id: String,
        epoch: u32,
        payload: Vec<u8>,
        now_ms: u64,
    ) -> Option<u64> {
        self.inner
            .lock()
            .unwrap()
            .enqueue_awaiting_key(conversation_id, epoch, payload, now_ms)
    }

    pub fn on_state_accepted(
        &self,
        conversation_id: String,
        new_epoch: u32,
        now_ms: u64,
    ) -> GroupStateAcceptedPlan {
        self.inner
            .lock()
            .unwrap()
            .on_state_accepted(&conversation_id, new_epoch, now_ms)
            .into()
    }

    pub fn pending_epochs_for_reconnect(&self, now_ms: u64) -> Vec<GroupPendingEpoch> {
        self.inner
            .lock()
            .unwrap()
            .pending_epochs_for_reconnect(now_ms)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn pop_due_key_retries(&self, now_ms: u64) -> GroupDueKeyRetries {
        self.inner
            .lock()
            .unwrap()
            .pop_due_key_retries(now_ms)
            .into()
    }

    pub fn next_retry_at_ms(&self) -> Option<u64> {
        self.inner.lock().unwrap().next_retry_at_ms()
    }

    pub fn can_request_key_sync(
        &self,
        conversation_id: String,
        admin_fingerprint: String,
        now_ms: u64,
        ignore_cooldown: bool,
    ) -> bool {
        self.inner.lock().unwrap().can_request_key_sync(
            &conversation_id,
            &admin_fingerprint,
            now_ms,
            ignore_cooldown,
        )
    }

    pub fn mark_key_sync_requested(
        &self,
        conversation_id: String,
        admin_fingerprint: String,
        now_ms: u64,
    ) {
        self.inner.lock().unwrap().mark_key_sync_requested(
            conversation_id,
            admin_fingerprint,
            now_ms,
        );
    }

    pub fn record_textless_check_in(&self, conversation_id: String, message_id: String) -> bool {
        self.inner
            .lock()
            .unwrap()
            .record_textless_check_in(conversation_id, message_id)
    }

    pub fn remove_group(&self, conversation_id: String) {
        self.inner.lock().unwrap().remove_group(&conversation_id);
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }
}

impl Default for GroupInboxBuffer {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OutboxWaitingMember {
    pub fingerprint: String,
    pub failed_attempts: u32,
}

impl From<protocol::OutboxWaitingMember> for OutboxWaitingMember {
    fn from(w: protocol::OutboxWaitingMember) -> Self {
        Self {
            fingerprint: w.fingerprint,
            failed_attempts: w.failed_attempts,
        }
    }
}

impl From<OutboxWaitingMember> for protocol::OutboxWaitingMember {
    fn from(w: OutboxWaitingMember) -> Self {
        Self {
            fingerprint: w.fingerprint,
            failed_attempts: w.failed_attempts,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupOutboxEntry {
    pub conversation_id: String,
    pub message_id: String,
    pub epoch: u32,
    pub payload: Vec<u8>,
    pub waiting: Vec<OutboxWaitingMember>,
    pub sent_over_mesh: bool,
    pub confirmed_by_relay: bool,
    pub created_at_ms: u64,
}

impl From<protocol::GroupOutboxEntry> for GroupOutboxEntry {
    fn from(e: protocol::GroupOutboxEntry) -> Self {
        Self {
            conversation_id: e.conversation_id,
            message_id: e.message_id,
            epoch: e.epoch,
            payload: e.payload,
            waiting: e.waiting.into_iter().map(Into::into).collect(),
            sent_over_mesh: e.sent_over_mesh,
            confirmed_by_relay: e.confirmed_by_relay,
            created_at_ms: e.created_at_ms,
        }
    }
}

impl From<GroupOutboxEntry> for protocol::GroupOutboxEntry {
    fn from(e: GroupOutboxEntry) -> Self {
        Self {
            conversation_id: e.conversation_id,
            message_id: e.message_id,
            epoch: e.epoch,
            payload: e.payload,
            waiting: e.waiting.into_iter().map(Into::into).collect(),
            sent_over_mesh: e.sent_over_mesh,
            confirmed_by_relay: e.confirmed_by_relay,
            created_at_ms: e.created_at_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupOutboxPruneSpec {
    pub conversation_id: String,
    pub epoch: u32,
    pub member_fingerprints: Vec<String>,
}

impl From<GroupOutboxPruneSpec> for protocol::GroupOutboxPruneSpec {
    fn from(s: GroupOutboxPruneSpec) -> Self {
        Self {
            conversation_id: s.conversation_id,
            epoch: s.epoch,
            member_fingerprints: s.member_fingerprints,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupOutboxRelayResult {
    pub updated: GroupOutboxEntry,
    pub removed_from_queue: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupOutboxMessageKey {
    pub conversation_id: String,
    pub message_id: String,
}

#[derive(uniffi::Object)]
pub struct GroupOutboxQueue {
    inner: Mutex<protocol::GroupOutboxQueue>,
}

#[uniffi::export]
impl GroupOutboxQueue {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(protocol::GroupOutboxQueue::new()),
        }
    }

    pub fn prepend_restored(&self, restored: Vec<GroupOutboxEntry>) {
        self.inner
            .lock()
            .unwrap()
            .prepend_restored(restored.into_iter().map(Into::into).collect());
    }

    pub fn entries(&self) -> Vec<GroupOutboxEntry> {
        self.inner
            .lock()
            .unwrap()
            .entries()
            .iter()
            .cloned()
            .map(Into::into)
            .collect()
    }

    pub fn find(&self, conversation_id: String, message_id: String) -> Option<GroupOutboxEntry> {
        self.inner
            .lock()
            .unwrap()
            .find(&conversation_id, &message_id)
            .map(Into::into)
    }

    pub fn add(&self, entry: GroupOutboxEntry) -> Vec<GroupOutboxEntry> {
        self.inner
            .lock()
            .unwrap()
            .add(entry.into())
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn mark_sent_over_mesh(&self, keys: Vec<GroupOutboxMessageKey>) -> bool {
        let pairs: Vec<(String, String)> = keys
            .into_iter()
            .map(|k| (k.conversation_id, k.message_id))
            .collect();
        self.inner.lock().unwrap().mark_sent_over_mesh(&pairs)
    }

    pub fn record_relay_result(
        &self,
        conversation_id: String,
        message_id: String,
        fingerprint: String,
        accepted: bool,
    ) -> Option<GroupOutboxRelayResult> {
        self.inner
            .lock()
            .unwrap()
            .record_relay_result(&conversation_id, &message_id, &fingerprint, accepted)
            .map(|r| GroupOutboxRelayResult {
                updated: r.updated.into(),
                removed_from_queue: r.removed_from_queue,
            })
    }

    pub fn prune(
        &self,
        now_ms: u64,
        active_groups: Vec<GroupOutboxPruneSpec>,
    ) -> Vec<GroupOutboxEntry> {
        let specs: Vec<protocol::GroupOutboxPruneSpec> =
            active_groups.into_iter().map(Into::into).collect();
        self.inner
            .lock()
            .unwrap()
            .prune(now_ms, &specs)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn remove_group(&self, conversation_id: String) -> Vec<GroupOutboxEntry> {
        self.inner
            .lock()
            .unwrap()
            .remove_group(&conversation_id)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }
}

impl Default for GroupOutboxQueue {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PendingKeyDeliveryKind {
    Invite,
    KeyUpdate,
}

impl From<protocol::PendingKeyDeliveryKind> for PendingKeyDeliveryKind {
    fn from(k: protocol::PendingKeyDeliveryKind) -> Self {
        match k {
            protocol::PendingKeyDeliveryKind::Invite => Self::Invite,
            protocol::PendingKeyDeliveryKind::KeyUpdate => Self::KeyUpdate,
        }
    }
}

impl From<PendingKeyDeliveryKind> for protocol::PendingKeyDeliveryKind {
    fn from(k: PendingKeyDeliveryKind) -> Self {
        match k {
            PendingKeyDeliveryKind::Invite => Self::Invite,
            PendingKeyDeliveryKind::KeyUpdate => Self::KeyUpdate,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupKeyRecipient {
    pub conversation_id: String,
    pub fingerprint: String,
}

impl From<GroupKeyRecipient> for protocol::GroupKeyRecipient {
    fn from(r: GroupKeyRecipient) -> Self {
        Self {
            conversation_id: r.conversation_id,
            fingerprint: r.fingerprint,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupKeyAttempt {
    pub epoch: u32,
    pub key: Vec<u8>,
    pub kind: PendingKeyDeliveryKind,
    pub destination: String,
}

impl TryFrom<GroupKeyAttempt> for protocol::GroupKeyAttempt {
    type Error = GroupCryptoError;
    fn try_from(a: GroupKeyAttempt) -> Result<Self, Self::Error> {
        let key: [u8; 32] = a
            .key
            .try_into()
            .map_err(|_| GroupCryptoError::MalformedPayload)?;
        Ok(Self {
            epoch: a.epoch,
            key,
            kind: a.kind.into(),
            destination: a.destination,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum KeyAttemptGate {
    Ready,
    AlreadyInFlight,
    Deferred { retry_at_ms: u64 },
    Exhausted,
}

impl From<protocol::KeyAttemptGate> for KeyAttemptGate {
    fn from(g: protocol::KeyAttemptGate) -> Self {
        match g {
            protocol::KeyAttemptGate::Ready => Self::Ready,
            protocol::KeyAttemptGate::AlreadyInFlight => Self::AlreadyInFlight,
            protocol::KeyAttemptGate::Deferred { retry_at_ms } => Self::Deferred { retry_at_ms },
            protocol::KeyAttemptGate::Exhausted => Self::Exhausted,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum KeyAttemptOutcome {
    Ignored,
    StaleCleared,
    ConfirmedClearPending,
    Failed {
        failures: u32,
        next_attempt_ms: Option<u64>,
    },
    DisconnectedKeptPending,
}

impl From<protocol::KeyAttemptOutcome> for KeyAttemptOutcome {
    fn from(o: protocol::KeyAttemptOutcome) -> Self {
        match o {
            protocol::KeyAttemptOutcome::Ignored => Self::Ignored,
            protocol::KeyAttemptOutcome::StaleCleared => Self::StaleCleared,
            protocol::KeyAttemptOutcome::ConfirmedClearPending => Self::ConfirmedClearPending,
            protocol::KeyAttemptOutcome::Failed {
                failures,
                next_attempt_ms,
            } => Self::Failed {
                failures,
                next_attempt_ms,
            },
            protocol::KeyAttemptOutcome::DisconnectedKeptPending => Self::DisconnectedKeptPending,
        }
    }
}

#[uniffi::export]
pub fn group_key_delivery_retry_delay_ms(failures: u32) -> u64 {
    protocol::group_key_delivery_retry_delay_ms(failures)
}

#[derive(uniffi::Object)]
pub struct GroupKeyDeliveryTracker {
    inner: Mutex<protocol::GroupKeyDeliveryTracker>,
}

#[uniffi::export]
impl GroupKeyDeliveryTracker {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(protocol::GroupKeyDeliveryTracker::new()),
        }
    }

    pub fn relay_generation(&self) -> u64 {
        self.inner.lock().unwrap().relay_generation()
    }

    pub fn can_begin_attempt(
        &self,
        recipient: GroupKeyRecipient,
        attempt: GroupKeyAttempt,
        now_ms: u64,
    ) -> Result<KeyAttemptGate, GroupCryptoError> {
        let r: protocol::GroupKeyRecipient = recipient.into();
        let a: protocol::GroupKeyAttempt = attempt.try_into()?;
        Ok(self
            .inner
            .lock()
            .unwrap()
            .can_begin_attempt(&r, &a, now_ms)
            .into())
    }

    pub fn begin_attempt(
        &self,
        recipient: GroupKeyRecipient,
        attempt: GroupKeyAttempt,
        now_ms: u64,
    ) -> Result<Option<u64>, GroupCryptoError> {
        let r: protocol::GroupKeyRecipient = recipient.into();
        let a: protocol::GroupKeyAttempt = attempt.try_into()?;
        Ok(self.inner.lock().unwrap().begin_attempt(r, a, now_ms))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_attempt(
        &self,
        recipient: GroupKeyRecipient,
        generation: u64,
        attempt: GroupKeyAttempt,
        accepted: bool,
        is_still_owed: bool,
        relay_connected: bool,
        now_ms: u64,
    ) -> Result<KeyAttemptOutcome, GroupCryptoError> {
        let r: protocol::GroupKeyRecipient = recipient.into();
        let a: protocol::GroupKeyAttempt = attempt.try_into()?;
        Ok(self
            .inner
            .lock()
            .unwrap()
            .complete_attempt(
                &r,
                generation,
                &a,
                accepted,
                is_still_owed,
                relay_connected,
                now_ms,
            )
            .into())
    }

    pub fn on_relay_disconnected(&self) -> u64 {
        self.inner.lock().unwrap().on_relay_disconnected()
    }

    pub fn on_pending_cleared(&self, recipient: GroupKeyRecipient) {
        let r: protocol::GroupKeyRecipient = recipient.into();
        self.inner.lock().unwrap().on_pending_cleared(&r);
    }

    pub fn next_retry_at_ms(&self) -> Option<u64> {
        self.inner.lock().unwrap().next_retry_at_ms()
    }

    pub fn remember_removal(
        &self,
        recipient: GroupKeyRecipient,
        member: GroupMember,
    ) -> Result<(), GroupCryptoError> {
        let r: protocol::GroupKeyRecipient = recipient.into();
        let m: wire::GroupMember = member.try_into()?;
        self.inner.lock().unwrap().remember_removal(r, m);
        Ok(())
    }

    pub fn lookup_removed(&self, recipient: GroupKeyRecipient) -> Option<GroupMember> {
        let r: protocol::GroupKeyRecipient = recipient.into();
        self.inner
            .lock()
            .unwrap()
            .lookup_removed(&r)
            .map(Into::into)
    }

    pub fn forget_removed(&self, recipient: GroupKeyRecipient) -> bool {
        let r: protocol::GroupKeyRecipient = recipient.into();
        self.inner.lock().unwrap().forget_removed(&r)
    }

    pub fn may_answer_key_sync(
        &self,
        conversation_id: String,
        sender_fingerprint: String,
        request_timestamp_ms: u64,
        now_ms: u64,
    ) -> bool {
        self.inner.lock().unwrap().may_answer_key_sync(
            conversation_id,
            sender_fingerprint,
            request_timestamp_ms,
            now_ms,
        )
    }

    pub fn may_replay_on_reconnect(
        &self,
        conversation_id: String,
        fingerprint: String,
        now_ms: u64,
    ) -> bool {
        self.inner
            .lock()
            .unwrap()
            .may_replay_on_reconnect(conversation_id, fingerprint, now_ms)
    }

    pub fn remove_group(&self, conversation_id: String) {
        self.inner.lock().unwrap().remove_group(&conversation_id);
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }
}

impl Default for GroupKeyDeliveryTracker {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Crew Radar State Reducer & Group Message Delivery Scheduler
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct CrewTimedLocation {
    pub value: CrewLocationBeacon,
    pub sent_at_ms: i64,
    pub expires_at_ms: i64,
}

impl From<protocol::CrewTimedLocation> for CrewTimedLocation {
    fn from(t: protocol::CrewTimedLocation) -> Self {
        Self {
            value: t.value.into(),
            sent_at_ms: t.sent_at_ms,
            expires_at_ms: t.expires_at_ms,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct CrewTimedCheckIn {
    pub value: CrewCheckInPayload,
    pub sent_at_ms: i64,
    pub expires_at_ms: i64,
}

impl From<protocol::CrewTimedCheckIn> for CrewTimedCheckIn {
    fn from(t: protocol::CrewTimedCheckIn) -> Self {
        Self {
            value: t.value.into(),
            sent_at_ms: t.sent_at_ms,
            expires_at_ms: t.expires_at_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CrewMemberPin {
    pub fingerprint: String,
    pub nickname: String,
    pub location: Option<CrewTimedLocation>,
    pub check_in: Option<CrewTimedCheckIn>,
    pub updated_at_ms: i64,
}

impl From<protocol::CrewMemberPin> for CrewMemberPin {
    fn from(p: protocol::CrewMemberPin) -> Self {
        Self {
            fingerprint: p.fingerprint,
            nickname: p.nickname,
            location: p.location.map(Into::into),
            check_in: p.check_in.map(Into::into),
            updated_at_ms: p.updated_at_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CrewGroupPinSnapshot {
    pub conversation_id: String,
    pub pins: Vec<CrewMemberPin>,
}

impl From<protocol::CrewGroupPinSnapshot> for CrewGroupPinSnapshot {
    fn from(s: protocol::CrewGroupPinSnapshot) -> Self {
        Self {
            conversation_id: s.conversation_id,
            pins: s.pins.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum CrewShareDuration {
    OneHour,
    ThreeHours,
    EightHours,
    UntilStopped,
}

impl From<protocol::CrewShareDuration> for CrewShareDuration {
    fn from(d: protocol::CrewShareDuration) -> Self {
        match d {
            protocol::CrewShareDuration::OneHour => Self::OneHour,
            protocol::CrewShareDuration::ThreeHours => Self::ThreeHours,
            protocol::CrewShareDuration::EightHours => Self::EightHours,
            protocol::CrewShareDuration::UntilStopped => Self::UntilStopped,
        }
    }
}

impl From<CrewShareDuration> for protocol::CrewShareDuration {
    fn from(d: CrewShareDuration) -> Self {
        match d {
            CrewShareDuration::OneHour => Self::OneHour,
            CrewShareDuration::ThreeHours => Self::ThreeHours,
            CrewShareDuration::EightHours => Self::EightHours,
            CrewShareDuration::UntilStopped => Self::UntilStopped,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct CrewShare {
    pub duration: CrewShareDuration,
    pub until_ms: Option<i64>,
}

impl From<protocol::CrewShare> for CrewShare {
    fn from(s: protocol::CrewShare) -> Self {
        Self {
            duration: s.duration.into(),
            until_ms: s.until_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CrewGroupShareEntry {
    pub conversation_id: String,
    pub share: CrewShare,
}

impl From<protocol::CrewGroupShareEntry> for CrewGroupShareEntry {
    fn from(e: protocol::CrewGroupShareEntry) -> Self {
        Self {
            conversation_id: e.conversation_id,
            share: e.share.into(),
        }
    }
}

/// Thread-safe in-memory Crew Radar state reducer exported via UniFFI.
#[derive(uniffi::Object)]
pub struct CrewRadarState {
    inner: Mutex<protocol::CrewRadarState>,
}

#[uniffi::export]
impl CrewRadarState {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(protocol::CrewRadarState::new()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        conversation_id: String,
        fingerprint: String,
        nickname: String,
        location: Option<CrewLocationBeacon>,
        check_in: Option<CrewCheckInPayload>,
        timestamp_ms: i64,
        now_ms: i64,
    ) -> bool {
        self.inner.lock().unwrap().record(
            conversation_id,
            fingerprint,
            nickname,
            location.map(Into::into),
            check_in.map(Into::into),
            timestamp_ms,
            now_ms,
        )
    }

    pub fn prune_expired(&self, now_ms: i64) -> bool {
        self.inner.lock().unwrap().prune_expired(now_ms)
    }

    pub fn next_expiry_ms(&self) -> Option<i64> {
        self.inner.lock().unwrap().next_expiry_ms()
    }

    pub fn all_pins(&self) -> Vec<CrewGroupPinSnapshot> {
        self.inner
            .lock()
            .unwrap()
            .all_pins()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn pins_for_group(&self, conversation_id: String) -> Vec<CrewMemberPin> {
        self.inner
            .lock()
            .unwrap()
            .pins_for_group(&conversation_id)
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn is_sharing(&self, conversation_id: String, now_ms: i64) -> bool {
        self.inner
            .lock()
            .unwrap()
            .is_sharing(&conversation_id, now_ms)
    }

    pub fn start_sharing(
        &self,
        conversation_id: String,
        duration: CrewShareDuration,
        now_ms: i64,
    ) -> CrewShare {
        self.inner
            .lock()
            .unwrap()
            .start_sharing(conversation_id, duration.into(), now_ms)
            .into()
    }

    pub fn stop_sharing(&self, conversation_id: String) -> bool {
        self.inner.lock().unwrap().stop_sharing(&conversation_id)
    }

    pub fn stop_all_sharing(&self) -> bool {
        self.inner.lock().unwrap().stop_all_sharing()
    }

    pub fn end_expired_shares(&self, now_ms: i64) -> bool {
        self.inner.lock().unwrap().end_expired_shares(now_ms)
    }

    pub fn active_shares(&self) -> Vec<CrewGroupShareEntry> {
        self.inner
            .lock()
            .unwrap()
            .active_shares()
            .into_iter()
            .map(Into::into)
            .collect()
    }

    pub fn retain_members(&self, conversation_id: String, fingerprints: Vec<String>) -> bool {
        self.inner
            .lock()
            .unwrap()
            .retain_members(&conversation_id, &fingerprints)
    }

    pub fn remove_group(&self, conversation_id: String) -> bool {
        self.inner.lock().unwrap().remove_group(&conversation_id)
    }

    pub fn wipe(&self) {
        self.inner.lock().unwrap().wipe();
    }
}

impl Default for CrewRadarState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum GroupInitialDeliveryStatus {
    Sent,
    Sending,
    Failed,
}

impl From<protocol::GroupInitialDeliveryStatus> for GroupInitialDeliveryStatus {
    fn from(s: protocol::GroupInitialDeliveryStatus) -> Self {
        match s {
            protocol::GroupInitialDeliveryStatus::Sent => Self::Sent,
            protocol::GroupInitialDeliveryStatus::Sending => Self::Sending,
            protocol::GroupInitialDeliveryStatus::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupMeshResendCandidate {
    pub conversation_id: String,
    pub message_id: String,
    pub created_at_ms: i64,
}

impl From<GroupMeshResendCandidate> for protocol::GroupMeshResendCandidate {
    fn from(c: GroupMeshResendCandidate) -> Self {
        Self {
            conversation_id: c.conversation_id,
            message_id: c.message_id,
            created_at_ms: c.created_at_ms,
        }
    }
}

#[uniffi::export]
pub fn group_is_valid_message_content(content: String) -> bool {
    protocol::group_is_valid_message_content(&content)
}

#[uniffi::export]
pub fn group_initial_delivery_status(
    is_on_mesh: bool,
    has_other_members: bool,
    can_use_relays: bool,
) -> GroupInitialDeliveryStatus {
    protocol::group_initial_delivery_status(is_on_mesh, has_other_members, can_use_relays).into()
}

/// Thread-safe reconnect mesh-resend throttler for `GroupMessageDelivery`.
#[derive(uniffi::Object)]
pub struct GroupMeshResendTracker {
    inner: Mutex<protocol::GroupMeshResendTracker>,
}

#[uniffi::export]
impl GroupMeshResendTracker {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(protocol::GroupMeshResendTracker::new()),
        }
    }

    pub fn select_reconnect_resends(
        &self,
        candidates: Vec<GroupMeshResendCandidate>,
        now_ms: i64,
    ) -> Vec<GroupOutboxMessageKey> {
        let inner: Vec<protocol::GroupMeshResendCandidate> =
            candidates.into_iter().map(Into::into).collect();
        self.inner
            .lock()
            .unwrap()
            .select_reconnect_resends(&inner, now_ms)
            .into_iter()
            .map(|(conversation_id, message_id)| GroupOutboxMessageKey {
                conversation_id,
                message_id,
            })
            .collect()
    }

    pub fn remove_group(&self, conversation_id: String) {
        self.inner.lock().unwrap().remove_group(&conversation_id);
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }
}

impl Default for GroupMeshResendTracker {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Crew Beacon MTU Omission, Dual-Signed CrewInvite & GroupRegistry
// ---------------------------------------------------------------------------

#[uniffi::export]
pub fn group_should_include_nostr_binding(crew: Option<CrewTelemetry>) -> bool {
    let Some(c) = crew else {
        return true;
    };
    if c.location.is_none() && c.check_in.is_none() {
        return crypto::group_should_include_nostr_binding(None);
    }
    let Ok(inner) = wire::CrewTelemetry::try_from(c) else {
        return false;
    };
    crypto::group_should_include_nostr_binding(Some(&inner))
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CrewInviteRecord {
    pub version: String,
    pub group_id: Vec<u8>,
    pub group_name: String,
    pub crew_mode_enabled: bool,
    pub inviter_nickname: String,
    pub inviter_noise_public_key: Vec<u8>,
    pub inviter_signing_public_key: Vec<u8>,
    pub inviter_nostr_npub: String,
    pub inviter_nostr_pubkey_hex: String,
    pub invite_token: Vec<u8>,
    pub binding_signature: Vec<u8>,
    pub ed25519_binding_signature: Option<Vec<u8>>,
}

impl From<nostr::CrewInvite> for CrewInviteRecord {
    fn from(c: nostr::CrewInvite) -> Self {
        Self {
            version: c.version,
            group_id: c.group_id.to_vec(),
            group_name: c.group_name,
            crew_mode_enabled: c.crew_mode_enabled,
            inviter_nickname: c.inviter_nickname,
            inviter_noise_public_key: c.inviter_noise_public_key.to_vec(),
            inviter_signing_public_key: c.inviter_signing_public_key.to_vec(),
            inviter_nostr_npub: c.inviter_nostr_npub,
            inviter_nostr_pubkey_hex: c.inviter_nostr_pubkey_hex,
            invite_token: c.invite_token.to_vec(),
            binding_signature: c.binding_signature.to_vec(),
            ed25519_binding_signature: c.ed25519_binding_signature.map(|s| s.to_vec()),
        }
    }
}

impl TryFrom<CrewInviteRecord> for nostr::CrewInvite {
    type Error = NostrError;
    fn try_from(c: CrewInviteRecord) -> Result<Self, Self::Error> {
        let group_id: [u8; wire::GROUP_ID_LENGTH] =
            c.group_id
                .try_into()
                .map_err(|_| NostrError::InvalidEvent {
                    reason: "group_id must be 16 bytes".into(),
                })?;
        let inviter_noise_public_key: [u8; 32] = c
            .inviter_noise_public_key
            .try_into()
            .map_err(|_| NostrError::InvalidPublicKey)?;
        let inviter_signing_public_key: [u8; 32] = c
            .inviter_signing_public_key
            .try_into()
            .map_err(|_| NostrError::InvalidPublicKey)?;
        let invite_token: [u8; nostr::CREW_INVITE_TOKEN_LENGTH] = c
            .invite_token
            .try_into()
            .map_err(|_| NostrError::InvalidEvent {
                reason: "invite_token must be 8 bytes".into(),
            })?;
        let binding_signature: [u8; 64] = c
            .binding_signature
            .try_into()
            .map_err(|_| NostrError::InvalidSignature)?;
        let ed25519_binding_signature = match c.ed25519_binding_signature {
            Some(v) => Some(v.try_into().map_err(|_| NostrError::InvalidSignature)?),
            None => None,
        };
        nostr::CrewInvite::from_verified_parts(
            group_id,
            &c.group_name,
            c.crew_mode_enabled,
            &c.inviter_nickname,
            inviter_noise_public_key,
            inviter_signing_public_key,
            &c.inviter_nostr_npub,
            invite_token,
            binding_signature,
            ed25519_binding_signature,
        )
        .map_err(Into::into)
    }
}

#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn crew_invite_create_signed(
    group_id: Vec<u8>,
    group_name: String,
    crew_mode_enabled: bool,
    inviter_nickname: String,
    inviter_noise_public_key: Vec<u8>,
    inviter_signing_public_key: Vec<u8>,
    invite_token: Vec<u8>,
    inviter_nostr_private_key_hex: String,
    ed25519_signing_seed: Option<Vec<u8>>,
) -> Result<CrewInviteRecord, NostrError> {
    let gid: [u8; wire::GROUP_ID_LENGTH] =
        group_id.try_into().map_err(|_| NostrError::InvalidEvent {
            reason: "group_id must be 16 bytes".into(),
        })?;
    let nk: [u8; 32] = inviter_noise_public_key
        .try_into()
        .map_err(|_| NostrError::InvalidPublicKey)?;
    let sk: [u8; 32] = inviter_signing_public_key
        .try_into()
        .map_err(|_| NostrError::InvalidPublicKey)?;
    let tok: [u8; nostr::CREW_INVITE_TOKEN_LENGTH] =
        invite_token
            .try_into()
            .map_err(|_| NostrError::InvalidEvent {
                reason: "invite_token must be 8 bytes".into(),
            })?;
    let seed: Option<[u8; 32]> = match ed25519_signing_seed {
        Some(s) => Some(s.try_into().map_err(|_| NostrError::InvalidPrivateKey)?),
        None => None,
    };
    nostr::CrewInvite::create_signed(
        gid,
        &group_name,
        crew_mode_enabled,
        &inviter_nickname,
        nk,
        sk,
        tok,
        &inviter_nostr_private_key_hex,
        seed.as_ref(),
    )
    .map(Into::into)
    .map_err(Into::into)
}

#[uniffi::export]
pub fn crew_invite_universal_url(
    invite: CrewInviteRecord,
    use_fragment: bool,
) -> Result<String, NostrError> {
    let inner: nostr::CrewInvite = invite.try_into()?;
    Ok(inner.to_universal_url(use_fragment))
}

#[uniffi::export]
pub fn crew_invite_deep_link_url(invite: CrewInviteRecord) -> Result<String, NostrError> {
    let inner: nostr::CrewInvite = invite.try_into()?;
    Ok(inner.to_deep_link_url())
}

#[uniffi::export]
pub fn crew_invite_parse_from_text(input: String) -> Option<CrewInviteRecord> {
    nostr::CrewInvite::parse_from_text(&input).map(Into::into)
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingKeyDeliveryEntry {
    pub fingerprint: String,
    pub kind: PendingKeyDeliveryKind,
    pub epoch: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VerifiedMemberNostrBindingEntry {
    pub fingerprint: String,
    pub signing_key: Vec<u8>,
    pub nostr_pubkey_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupRegistryRecordFfi {
    pub group: BitchatGroup,
    pub key: Vec<u8>,
    pub is_unsolicited: bool,
    pub is_unseen: bool,
    pub pending: Vec<PendingKeyDeliveryEntry>,
    pub verified_routes: Vec<VerifiedMemberNostrBindingEntry>,
    pub added_at_ms: i64,
}

impl From<protocol::GroupRegistryRecord> for GroupRegistryRecordFfi {
    fn from(r: protocol::GroupRegistryRecord) -> Self {
        let mut pending: Vec<PendingKeyDeliveryEntry> = r
            .pending
            .into_iter()
            .map(|(fingerprint, p)| PendingKeyDeliveryEntry {
                fingerprint,
                kind: p.kind.into(),
                epoch: p.epoch,
            })
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut pending, |a, b| {
            a.fingerprint.cmp(&b.fingerprint)
        });

        let mut verified_routes: Vec<VerifiedMemberNostrBindingEntry> = r
            .verified_routes
            .into_iter()
            .map(|(fingerprint, b)| VerifiedMemberNostrBindingEntry {
                fingerprint,
                signing_key: b.signing_key.to_vec(),
                nostr_pubkey_hex: b.nostr_pubkey_hex,
            })
            .collect();
        bitchat_wire::compact_sort_unstable_by(&mut verified_routes, |a, b| {
            a.fingerprint.cmp(&b.fingerprint)
        });

        Self {
            group: r.group.into(),
            key: r.key.to_vec(),
            is_unsolicited: r.is_unsolicited,
            is_unseen: r.is_unseen,
            pending,
            verified_routes,
            added_at_ms: r.added_at_ms,
        }
    }
}

impl TryFrom<GroupRegistryRecordFfi> for protocol::GroupRegistryRecord {
    type Error = GroupCryptoError;
    fn try_from(r: GroupRegistryRecordFfi) -> Result<Self, Self::Error> {
        let group: wire::BitchatGroup = r.group.try_into()?;
        let key: [u8; wire::GROUP_KEY_LENGTH] = r
            .key
            .try_into()
            .map_err(|_| GroupCryptoError::MalformedPayload)?;
        let pending = r
            .pending
            .into_iter()
            .map(|p| {
                (
                    p.fingerprint,
                    protocol::PendingKeyDelivery {
                        kind: p.kind.into(),
                        epoch: p.epoch,
                    },
                )
            })
            .collect();
        let mut verified_routes = std::collections::HashMap::new();
        for b in r.verified_routes {
            let signing_key: [u8; 32] = b
                .signing_key
                .try_into()
                .map_err(|_| GroupCryptoError::MalformedPayload)?;
            verified_routes.insert(
                b.fingerprint,
                protocol::VerifiedMemberNostrBinding {
                    signing_key,
                    nostr_pubkey_hex: b.nostr_pubkey_hex,
                },
            );
        }
        Ok(Self {
            group,
            key,
            is_unsolicited: r.is_unsolicited,
            is_unseen: r.is_unseen,
            pending,
            verified_routes,
            added_at_ms: r.added_at_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DepartedGroupEpoch {
    pub group_id: Vec<u8>,
    pub through_epoch: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupRegistrySnapshotFfi {
    pub records: Vec<GroupRegistryRecordFfi>,
    pub departed_epochs: Vec<DepartedGroupEpoch>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupMemberMatch {
    pub group_id: Vec<u8>,
    pub member: GroupMember,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingKeyDeliveryInput {
    pub fingerprint: String,
    pub kind: PendingKeyDeliveryKind,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MemberNostrPubkeyUpdate {
    pub fingerprint: String,
    pub nostr_pubkey_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum GroupUpsertOutcomeFfi {
    Inserted,
    Updated,
    RejectedMalformed,
    RejectedWrongCreator,
    RejectedDeparted,
    RejectedQuotaFull,
}

impl From<protocol::GroupUpsertOutcome> for GroupUpsertOutcomeFfi {
    fn from(o: protocol::GroupUpsertOutcome) -> Self {
        match o {
            protocol::GroupUpsertOutcome::Inserted => Self::Inserted,
            protocol::GroupUpsertOutcome::Updated => Self::Updated,
            protocol::GroupUpsertOutcome::RejectedMalformed => Self::RejectedMalformed,
            protocol::GroupUpsertOutcome::RejectedWrongCreator => Self::RejectedWrongCreator,
            protocol::GroupUpsertOutcome::RejectedDeparted => Self::RejectedDeparted,
            protocol::GroupUpsertOutcome::RejectedQuotaFull => Self::RejectedQuotaFull,
        }
    }
}

/// Thread-safe Sans-I/O private-group registry (`GroupStore` invariants shared by iOS & Android).
#[derive(Default, uniffi::Object)]
pub struct GroupRegistry {
    inner: Mutex<protocol::GroupRegistry>,
}

#[uniffi::export]
impl GroupRegistry {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> u32 {
        self.inner.lock().unwrap().len() as u32
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().is_empty()
    }

    pub fn records(&self) -> Vec<GroupRegistryRecordFfi> {
        self.inner
            .lock()
            .unwrap()
            .records()
            .iter()
            .cloned()
            .map(Into::into)
            .collect()
    }

    pub fn record_by_group_id(&self, group_id: Vec<u8>) -> Option<GroupRegistryRecordFfi> {
        let gid: [u8; wire::GROUP_ID_LENGTH] = group_id.try_into().ok()?;
        self.inner
            .lock()
            .unwrap()
            .record_by_group_id(&gid)
            .cloned()
            .map(Into::into)
    }

    pub fn record_by_conversation_id(
        &self,
        conversation_id: String,
    ) -> Option<GroupRegistryRecordFfi> {
        self.inner
            .lock()
            .unwrap()
            .record_by_conversation_id(&conversation_id)
            .cloned()
            .map(Into::into)
    }

    pub fn departed_epoch(&self, group_id: Vec<u8>) -> Option<u32> {
        let gid: [u8; wire::GROUP_ID_LENGTH] = group_id.try_into().ok()?;
        self.inner.lock().unwrap().departed_epoch(&gid)
    }

    pub fn is_removed(&self, group_id: Vec<u8>, through_epoch: u32) -> bool {
        let Ok(gid): Result<[u8; wire::GROUP_ID_LENGTH], _> = group_id.try_into() else {
            return false;
        };
        self.inner.lock().unwrap().is_removed(&gid, through_epoch)
    }

    pub fn upsert(
        &self,
        group: BitchatGroup,
        key: Vec<u8>,
        is_unsolicited: bool,
        added_at_ms: i64,
    ) -> GroupUpsertOutcomeFfi {
        let Ok(inner_group) = wire::BitchatGroup::try_from(group) else {
            return GroupUpsertOutcomeFfi::RejectedMalformed;
        };
        let Ok(key_arr): Result<[u8; wire::GROUP_KEY_LENGTH], _> = key.try_into() else {
            return GroupUpsertOutcomeFfi::RejectedMalformed;
        };
        self.inner
            .lock()
            .unwrap()
            .upsert(inner_group, key_arr, is_unsolicited, added_at_ms)
            .into()
    }

    pub fn remove_group(&self, group_id: Vec<u8>, through_epoch: u32) -> bool {
        let Ok(gid): Result<[u8; wire::GROUP_ID_LENGTH], _> = group_id.try_into() else {
            return false;
        };
        self.inner.lock().unwrap().remove_group(&gid, through_epoch)
    }

    pub fn mark_seen(&self, group_id: Vec<u8>) -> bool {
        let Ok(gid): Result<[u8; wire::GROUP_ID_LENGTH], _> = group_id.try_into() else {
            return false;
        };
        self.inner.lock().unwrap().mark_seen(&gid)
    }

    pub fn mark_participated(&self, group_id: Vec<u8>) -> bool {
        let Ok(gid): Result<[u8; wire::GROUP_ID_LENGTH], _> = group_id.try_into() else {
            return false;
        };
        self.inner.lock().unwrap().mark_participated(&gid)
    }

    pub fn record_pending_key_deliveries(
        &self,
        group_id: Vec<u8>,
        deliveries: Vec<PendingKeyDeliveryInput>,
        epoch: u32,
    ) -> bool {
        let Ok(gid): Result<[u8; wire::GROUP_ID_LENGTH], _> = group_id.try_into() else {
            return false;
        };
        let pairs: Vec<(String, protocol::PendingKeyDeliveryKind)> = deliveries
            .into_iter()
            .map(|d| (d.fingerprint, d.kind.into()))
            .collect();
        self.inner
            .lock()
            .unwrap()
            .record_pending_key_deliveries(&gid, &pairs, epoch)
    }

    pub fn clear_pending_key_deliveries(
        &self,
        group_id: Vec<u8>,
        fingerprints: Vec<String>,
    ) -> u32 {
        let Ok(gid): Result<[u8; wire::GROUP_ID_LENGTH], _> = group_id.try_into() else {
            return 0;
        };
        self.inner
            .lock()
            .unwrap()
            .clear_pending_key_deliveries(&gid, &fingerprints) as u32
    }

    pub fn pending_fingerprints_matching_short_peer_id(
        &self,
        short_peer_id: String,
    ) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .pending_fingerprints_matching_short_peer_id(&short_peer_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn rotate_key(
        &self,
        group_id: Vec<u8>,
        new_key: Vec<u8>,
        members: Vec<GroupMember>,
        admin_fingerprints: Vec<String>,
        own_fingerprint: String,
        invited_fingerprints: Vec<String>,
        crew_mode_enabled: Option<bool>,
    ) -> Option<GroupRegistryRecordFfi> {
        let gid: [u8; wire::GROUP_ID_LENGTH] = group_id.try_into().ok()?;
        let key_arr: [u8; wire::GROUP_KEY_LENGTH] = new_key.try_into().ok()?;
        let inner_members: Vec<wire::GroupMember> = members
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        self.inner
            .lock()
            .unwrap()
            .rotate_key(
                &gid,
                key_arr,
                inner_members,
                admin_fingerprints,
                &own_fingerprint,
                &invited_fingerprints,
                crew_mode_enabled,
            )
            .map(Into::into)
    }

    pub fn record_verified_member_nostr_pubkey(
        &self,
        group_id: Vec<u8>,
        member_fingerprint: String,
        signing_key: Vec<u8>,
        nostr_pubkey_hex: String,
    ) -> bool {
        let Ok(gid): Result<[u8; wire::GROUP_ID_LENGTH], _> = group_id.try_into() else {
            return false;
        };
        let Ok(sk): Result<[u8; 32], _> = signing_key.try_into() else {
            return false;
        };
        self.inner
            .lock()
            .unwrap()
            .record_verified_member_nostr_pubkey(&gid, &member_fingerprint, sk, &nostr_pubkey_hex)
    }

    pub fn verified_members_for_nostr_pubkey(
        &self,
        nostr_pubkey_hex: String,
    ) -> Vec<GroupMemberMatch> {
        self.inner
            .lock()
            .unwrap()
            .verified_members_for_nostr_pubkey(&nostr_pubkey_hex)
            .into_iter()
            .map(|(gid, member)| GroupMemberMatch {
                group_id: gid.to_vec(),
                member: member.into(),
            })
            .collect()
    }

    pub fn update_member_nostr_pubkeys(
        &self,
        group_id: Vec<u8>,
        updates: Vec<MemberNostrPubkeyUpdate>,
        overwrite_existing: bool,
    ) -> u32 {
        let Ok(gid): Result<[u8; wire::GROUP_ID_LENGTH], _> = group_id.try_into() else {
            return 0;
        };
        let pairs: Vec<(String, String)> = updates
            .into_iter()
            .map(|u| (u.fingerprint, u.nostr_pubkey_hex))
            .collect();
        self.inner
            .lock()
            .unwrap()
            .update_member_nostr_pubkeys(&gid, &pairs, overwrite_existing) as u32
    }

    pub fn export_snapshot(&self) -> GroupRegistrySnapshotFfi {
        let snap = self.inner.lock().unwrap().export_snapshot();
        GroupRegistrySnapshotFfi {
            records: snap.records.into_iter().map(Into::into).collect(),
            departed_epochs: snap
                .departed_epochs
                .into_iter()
                .map(|(gid, through_epoch)| DepartedGroupEpoch {
                    group_id: gid.to_vec(),
                    through_epoch,
                })
                .collect(),
        }
    }

    pub fn import_snapshot(&self, snapshot: GroupRegistrySnapshotFfi) -> u32 {
        let records = snapshot
            .records
            .into_iter()
            .filter_map(|r| protocol::GroupRegistryRecord::try_from(r).ok())
            .collect();
        let departed_epochs = snapshot
            .departed_epochs
            .into_iter()
            .filter_map(|d| {
                let gid: [u8; wire::GROUP_ID_LENGTH] = d.group_id.try_into().ok()?;
                Some((gid, d.through_epoch))
            })
            .collect();
        self.inner
            .lock()
            .unwrap()
            .import_snapshot(protocol::GroupRegistrySnapshot {
                records,
                departed_epochs,
            }) as u32
    }

    pub fn wipe(&self) {
        self.inner.lock().unwrap().wipe();
    }
}
