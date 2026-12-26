//! Wire codecs, TLV framing, Crew Mode telemetry, and signing preimage builders
//! for BitChat Private Groups & Crews (`MessageType::GroupMessage` / `0x32`).
//!
//! Shared across iOS (`Services/Groups`) and Android (`com.bitchat.android.groups`)
//! for byte-for-byte interoperability.

use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};
use unicode_segmentation::UnicodeSegmentation;

use crate::error::WireError;

pub const GROUP_ID_LENGTH: usize = 16;
pub const GROUP_KEY_LENGTH: usize = 32;
pub const GROUP_MAX_MEMBERS: usize = 64;
pub const GROUP_MAX_GROUPS: usize = 64;
pub const GROUP_MAX_UNSOLICITED_PER_CREATOR: usize = 2;
pub const GROUP_MAX_UNSOLICITED: usize = 8;
pub const GROUP_MAX_EPOCH: u32 = 0xffff_fffe;
pub const GROUP_MAX_EPOCH_STEP: u32 = 1_024;
pub const GROUP_MAX_NAME_LENGTH: usize = 40;
pub const GROUP_MAX_NAME_UTF8_BYTES: usize = 160;
pub const GROUP_MAX_MESSAGE_ID_BYTES: usize = 128;
pub const GROUP_ROSTER_MAX_NICKNAME_BYTES: usize = 64;

pub const CREW_LOCATION_WIRE_SIZE: usize = 15;
pub const CREW_CHECKIN_WIRE_SIZE: usize = 2;
pub const CREW_LOCATION_DEFAULT_TTL_SECONDS: u16 = 1_800;
pub const CREW_LOCATION_MIN_TTL_SECONDS: u16 = 60;
const CREW_NO_HEADING: u16 = 0xFFFF;
const CREW_NO_BATTERY: u8 = 0xFF;
const CREW_MAX_LAT_MICRODEGREES: i32 = 90_000_000;
const CREW_MAX_LON_MICRODEGREES: i32 = 180_000_000;
const EARTH_RADIUS_METERS: f64 = 6_371_000.0;

const GROUP_PEER_ID_PREFIX: &str = "group_";

pub const GROUP_MSG_SIGNING_DOMAIN_V2: &[u8] = b"bitchat-group-msg-v2";
pub const GROUP_MSG_SIGNING_DOMAIN_V1: &[u8] = b"bitchat-group-msg-v1";
pub const GROUP_STATE_SIGNING_DOMAIN_V3: &[u8] = b"bitchat-group-v3";
pub const GROUP_STATE_SIGNING_DOMAIN_V2: &[u8] = b"bitchat-group-v2";
pub const GROUP_STATE_SIGNING_DOMAIN_V1: &[u8] = b"bitchat-group-v1";
pub const GROUP_KEYSYNC_MAGIC: &[u8] = b"BCKS1\0";
pub const GROUP_KEYSYNC_SIGNING_DOMAIN: &[u8] = b"bitchat-group-keysync-v1";
pub const GROUP_NOSTR_BINDING_DOMAIN: &[u8] = b"bitchat-group-nostr-bind-v1";
pub const CREW_TELEMETRY_SIGNING_DOMAIN: &[u8] = b"bitchat-crew-v1";

// Envelope TLV tags
const ENV_FIELD_GROUP_ID: u8 = 0x01;
const ENV_FIELD_EPOCH: u8 = 0x02;
const ENV_FIELD_NONCE: u8 = 0x03;
const ENV_FIELD_CIPHERTEXT: u8 = 0x04;
const ENV_FIELD_SILENT_TELEMETRY: u8 = 0x05;
const SILENT_TELEMETRY_MARKER: u8 = 0x01;

// State TLV tags
const STATE_FIELD_GROUP_ID: u8 = 0x01;
const STATE_FIELD_NAME: u8 = 0x02;
const STATE_FIELD_KEY: u8 = 0x03;
const STATE_FIELD_EPOCH: u8 = 0x04;
const STATE_FIELD_ROSTER: u8 = 0x05;
const STATE_FIELD_CREATOR: u8 = 0x06;
const STATE_FIELD_IOS_LEGACY_SIG: u8 = 0x07;
const STATE_FIELD_ROUTING: u8 = 0x08;
const STATE_FIELD_ADMINS: u8 = 0x09;
const STATE_FIELD_SIGNER: u8 = 0x0a;
const STATE_FIELD_CREW_MODE: u8 = 0x0b;
const STATE_FIELD_SIGNATURE_V3: u8 = 0x0c;

// Key sync request TLV tags
const KEYSYNC_FIELD_GROUP_ID: u8 = 0x01;
const KEYSYNC_FIELD_CURRENT_EPOCH: u8 = 0x02;
const KEYSYNC_FIELD_OBSERVED_EPOCH: u8 = 0x03;
const KEYSYNC_FIELD_REQUESTER: u8 = 0x04;
const KEYSYNC_FIELD_TIMESTAMP: u8 = 0x05;
const KEYSYNC_FIELD_SIGNATURE: u8 = 0x06;

// ---------------------------------------------------------------------------
// Generic Group TLV (`type(1) || len(2 BE) || value`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupTlvField {
    pub field_type: u8,
    pub value: Vec<u8>,
}

pub fn encode_group_tlv(fields: &[(u8, &[u8])]) -> Result<Vec<u8>, WireError> {
    let mut total = 0usize;
    for (_, val) in fields {
        if val.len() > u16::MAX as usize {
            return Err(WireError::InvalidPayload("group TLV value exceeds UInt16"));
        }
        total += 3 + val.len();
    }
    let mut out = Vec::with_capacity(total);
    for &(field_type, val) in fields {
        out.push(field_type);
        out.extend_from_slice(&(val.len() as u16).to_be_bytes());
        out.extend_from_slice(val);
    }
    Ok(out)
}

pub fn parse_group_tlv(data: &[u8]) -> Option<Vec<GroupTlvField>> {
    let mut fields = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        if data.len() - offset < 3 {
            return None;
        }
        let field_type = data[offset];
        let len = u16::from_be_bytes([data[offset + 1], data[offset + 2]]) as usize;
        offset += 3;
        if data.len() - offset < len {
            return None;
        }
        fields.push(GroupTlvField {
            field_type,
            value: data[offset..offset + len].to_vec(),
        });
        offset += len;
    }
    Some(fields)
}

// ---------------------------------------------------------------------------
// Group Identifiers & Validation
// ---------------------------------------------------------------------------

pub fn is_lowercase_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn decode_fixed_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    if hex_str.len() != 64 {
        return None;
    }
    let bytes = hex::decode(hex_str).ok()?;
    bytes.try_into().ok()
}

pub fn group_peer_id(group_id: &[u8; GROUP_ID_LENGTH]) -> String {
    format!("{GROUP_PEER_ID_PREFIX}{}", hex::encode(group_id))
}

pub fn group_id_from_peer_id(peer_id: &str) -> Option<[u8; GROUP_ID_LENGTH]> {
    let lower = peer_id.to_ascii_lowercase();
    let hex_part = lower.strip_prefix(GROUP_PEER_ID_PREFIX)?;
    if hex_part.len() != 32
        || !hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let raw = hex::decode(hex_part).ok()?;
    raw.try_into().ok()
}

pub fn is_group_peer_id(peer_id: &str) -> bool {
    group_id_from_peer_id(peer_id).is_some()
}

/// Validates a group name matching iOS & Android rules:
/// non-blank, `<= 40` UAX #29 grapheme clusters (trimmed), `<= 160` UTF-8 bytes (raw).
pub fn is_valid_group_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed.graphemes(true).count() <= GROUP_MAX_NAME_LENGTH
        && name.len() <= GROUP_MAX_NAME_UTF8_BYTES
}

/// Validates a group message ID: non-empty, `<= 128` UTF-8 bytes, no ASCII control characters.
pub fn is_valid_group_message_id(message_id: &str) -> bool {
    !message_id.is_empty()
        && message_id.len() <= GROUP_MAX_MESSAGE_ID_BYTES
        && message_id
            .chars()
            .all(|c| (c as u32) >= 0x20 && (c as u32) != 0x7f)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

// ---------------------------------------------------------------------------
// Group Models & Roster Coding
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMember {
    /// 64 lowercase hex SHA-256 fingerprint of the member's Noise static key.
    pub fingerprint: String,
    /// 32-byte Ed25519 signing public key.
    pub signing_key: [u8; 32],
    pub nickname: String,
    /// Optional 64 lowercase hex x-only Nostr public key.
    pub nostr_pubkey_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitchatGroup {
    pub group_id: [u8; GROUP_ID_LENGTH],
    pub name: String,
    pub epoch: u32,
    pub members: Vec<GroupMember>,
    pub creator_fingerprint: String,
    pub admin_fingerprints: Vec<String>,
    pub crew_mode_enabled: bool,
}

impl BitchatGroup {
    pub fn peer_id(&self) -> String {
        group_peer_id(&self.group_id)
    }

    pub fn member(&self, fingerprint: &str) -> Option<&GroupMember> {
        self.members.iter().find(|m| m.fingerprint == fingerprint)
    }

    pub fn member_with_signing_key(&self, signing_key: &[u8; 32]) -> Option<&GroupMember> {
        self.members.iter().find(|m| &m.signing_key == signing_key)
    }

    pub fn is_member(&self, fingerprint: &str) -> bool {
        self.member(fingerprint).is_some()
    }

    pub fn is_admin(&self, fingerprint: &str) -> bool {
        fingerprint == self.creator_fingerprint
            || self.admin_fingerprints.iter().any(|a| a == fingerprint)
    }

    /// Founder must stay pinned by BOTH fingerprint and signing key across rotations.
    pub fn has_same_creator(&self, other: &Self) -> bool {
        let Some(mine) = self.member(&self.creator_fingerprint) else {
            return false;
        };
        let Some(theirs) = other.member(&other.creator_fingerprint) else {
            return false;
        };
        mine.fingerprint == theirs.fingerprint && mine.signing_key == theirs.signing_key
    }

    pub fn is_well_formed(&self) -> bool {
        if self.epoch < 1 || self.epoch > GROUP_MAX_EPOCH {
            return false;
        }
        if !is_valid_group_name(&self.name) {
            return false;
        }
        if self.members.is_empty() || self.members.len() > GROUP_MAX_MEMBERS {
            return false;
        }
        let mut seen = HashSet::with_capacity(self.members.len());
        let mut seen_keys = HashSet::with_capacity(self.members.len());
        for m in &self.members {
            if !is_lowercase_hex_64(&m.fingerprint)
                || !seen.insert(m.fingerprint.as_str())
                || !seen_keys.insert(m.signing_key)
                || m.nickname.len() > GROUP_ROSTER_MAX_NICKNAME_BYTES
            {
                return false;
            }
        }
        if !seen.contains(self.creator_fingerprint.as_str()) {
            return false;
        }
        if self.admin_fingerprints.is_empty() || self.admin_fingerprints.len() > GROUP_MAX_MEMBERS {
            return false;
        }
        let mut seen_admins = HashSet::with_capacity(self.admin_fingerprints.len());
        for admin in &self.admin_fingerprints {
            if !seen.contains(admin.as_str()) || !seen_admins.insert(admin.as_str()) {
                return false;
            }
        }
        seen_admins.contains(self.creator_fingerprint.as_str())
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &[u8] {
    let mut end = 0usize;
    for g in s.graphemes(true) {
        let next = end + g.len();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    &s.as_bytes()[..end]
}

/// Encodes `count(1) || (fingerprint(32) || signing_key(32) || nick_len(1) || nick)*`.
pub fn encode_group_roster(members: &[GroupMember]) -> Option<Vec<u8>> {
    if members.len() > GROUP_MAX_MEMBERS {
        return None;
    }
    let mut out = Vec::with_capacity(1 + members.len() * 72);
    out.push(members.len() as u8);
    for m in members {
        let fp = decode_fixed_hex_32(&m.fingerprint)?;
        let nick = truncate_utf8_bytes(&m.nickname, GROUP_ROSTER_MAX_NICKNAME_BYTES);
        out.extend_from_slice(&fp);
        out.extend_from_slice(&m.signing_key);
        out.push(nick.len() as u8);
        out.extend_from_slice(nick);
    }
    Some(out)
}

pub fn decode_group_roster(data: &[u8]) -> Option<Vec<GroupMember>> {
    let &count_u8 = data.first()?;
    let count = count_u8 as usize;
    if count > GROUP_MAX_MEMBERS {
        return None;
    }
    let mut members = Vec::with_capacity(count);
    let mut seen_fps = HashSet::with_capacity(count);
    let mut seen_keys = HashSet::with_capacity(count);
    let mut offset = 1usize;
    for _ in 0..count {
        if data.len() - offset < 65 {
            return None;
        }
        let fingerprint = hex::encode(&data[offset..offset + 32]);
        let mut signing_key = [0u8; 32];
        signing_key.copy_from_slice(&data[offset + 32..offset + 64]);
        let nick_len = data[offset + 64] as usize;
        if nick_len > GROUP_ROSTER_MAX_NICKNAME_BYTES {
            return None;
        }
        if !seen_fps.insert(fingerprint.clone()) || !seen_keys.insert(signing_key) {
            return None;
        }
        offset += 65;
        if data.len() - offset < nick_len {
            return None;
        }
        let nickname = std::str::from_utf8(&data[offset..offset + nick_len])
            .ok()?
            .to_string();
        offset += nick_len;
        members.push(GroupMember {
            fingerprint,
            signing_key,
            nickname,
            nostr_pubkey_hex: None,
        });
    }
    if offset == data.len() {
        Some(members)
    } else {
        None
    }
}

pub fn encode_group_admins(admins: &[String]) -> Option<Vec<u8>> {
    if admins.is_empty() || admins.len() > GROUP_MAX_MEMBERS {
        return None;
    }
    let mut out = Vec::with_capacity(1 + admins.len() * 32);
    out.push(admins.len() as u8);
    for fp in admins {
        out.extend_from_slice(&decode_fixed_hex_32(fp)?);
    }
    Some(out)
}

pub fn decode_group_admins(data: &[u8]) -> Option<Vec<String>> {
    let &count_u8 = data.first()?;
    let count = count_u8 as usize;
    if count == 0 || count > GROUP_MAX_MEMBERS || data.len() != 1 + count * 32 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let start = 1 + i * 32;
        out.push(hex::encode(&data[start..start + 32]));
    }
    Some(out)
}

pub fn encode_group_routing(members: &[GroupMember]) -> Option<Vec<u8>> {
    let mut routes: Vec<([u8; 32], [u8; 32])> = Vec::new();
    for m in members {
        let Some(ref pk_hex) = m.nostr_pubkey_hex else {
            continue;
        };
        let Some(pk) = decode_fixed_hex_32(pk_hex) else {
            continue;
        };
        let Some(fp) = decode_fixed_hex_32(&m.fingerprint) else {
            continue;
        };
        routes.push((fp, pk));
    }
    if routes.is_empty() || routes.len() > GROUP_MAX_MEMBERS {
        return None;
    }
    let mut out = Vec::with_capacity(1 + routes.len() * 64);
    out.push(routes.len() as u8);
    for (fp, pk) in routes {
        out.extend_from_slice(&fp);
        out.extend_from_slice(&pk);
    }
    Some(out)
}

pub fn decode_group_routing(data: &[u8]) -> Option<HashMap<String, String>> {
    let &count_u8 = data.first()?;
    let count = count_u8 as usize;
    if count == 0 || count > GROUP_MAX_MEMBERS || data.len() != 1 + count * 64 {
        return None;
    }
    let mut map = HashMap::with_capacity(count);
    for i in 0..count {
        let start = 1 + i * 64;
        let fp = hex::encode(&data[start..start + 32]);
        let pk = hex::encode(&data[start + 32..start + 64]);
        if map.insert(fp, pk).is_some() {
            return None;
        }
    }
    Some(map)
}

// ---------------------------------------------------------------------------
// Cleartext Group Message Envelope
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMessageEnvelope {
    pub group_id: [u8; GROUP_ID_LENGTH],
    pub epoch: u32,
    pub nonce: [u8; 12],
    /// ChaCha20-Poly1305 ciphertext followed by its 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
    pub is_silent_telemetry: bool,
}

impl GroupMessageEnvelope {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.ciphertext.len() <= 16 {
            return Err(WireError::InvalidPayload(
                "group envelope ciphertext must exceed 16-byte authentication tag",
            ));
        }
        let epoch_bytes = self.epoch.to_be_bytes();
        let silent = [SILENT_TELEMETRY_MARKER];
        let mut fields: Vec<(u8, &[u8])> = vec![
            (ENV_FIELD_GROUP_ID, &self.group_id),
            (ENV_FIELD_EPOCH, &epoch_bytes),
            (ENV_FIELD_NONCE, &self.nonce),
            (ENV_FIELD_CIPHERTEXT, &self.ciphertext),
        ];
        if self.is_silent_telemetry {
            fields.push((ENV_FIELD_SILENT_TELEMETRY, &silent));
        }
        encode_group_tlv(&fields)
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        let fields = parse_group_tlv(data)?;
        let mut group_id: Option<[u8; GROUP_ID_LENGTH]> = None;
        let mut epoch: Option<u32> = None;
        let mut nonce: Option<[u8; 12]> = None;
        let mut ciphertext: Option<Vec<u8>> = None;
        let mut is_silent_telemetry: Option<bool> = None;

        for f in fields {
            match f.field_type {
                ENV_FIELD_GROUP_ID => {
                    if group_id.is_some() {
                        return None;
                    }
                    group_id = Some(f.value.try_into().ok()?);
                }
                ENV_FIELD_EPOCH => {
                    if epoch.is_some() {
                        return None;
                    }
                    let arr: [u8; 4] = f.value.try_into().ok()?;
                    epoch = Some(u32::from_be_bytes(arr));
                }
                ENV_FIELD_NONCE => {
                    if nonce.is_some() {
                        return None;
                    }
                    nonce = Some(f.value.try_into().ok()?);
                }
                ENV_FIELD_CIPHERTEXT => {
                    if ciphertext.is_some() || f.value.len() <= 16 {
                        return None;
                    }
                    ciphertext = Some(f.value);
                }
                ENV_FIELD_SILENT_TELEMETRY => {
                    if is_silent_telemetry.is_some() {
                        return None;
                    }
                    // Only exact [0x01] marks silent telemetry; other values decode as false
                    // for forward compatibility (matches iOS & Android CrewModeProtocolTest).
                    is_silent_telemetry = Some(f.value.as_slice() == [SILENT_TELEMETRY_MARKER]);
                }
                _ => {}
            }
        }

        Some(Self {
            group_id: group_id?,
            epoch: epoch?,
            nonce: nonce?,
            ciphertext: ciphertext?,
            is_silent_telemetry: is_silent_telemetry.unwrap_or(false),
        })
    }
}

// ---------------------------------------------------------------------------
// Crew Mode Telemetry & Great-Circle Radar Math
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrewLocationBeacon {
    pub latitude_microdegrees: i32,
    pub longitude_microdegrees: i32,
    pub accuracy_meters: u16,
    pub heading_degrees: Option<u16>,
    pub battery_percent: Option<u8>,
    pub ttl_seconds: u16,
}

impl CrewLocationBeacon {
    pub fn from_degrees(
        latitude: f64,
        longitude: f64,
        accuracy_meters: i32,
        heading_degrees: Option<i32>,
        battery_percent: Option<i32>,
        ttl_seconds: i32,
    ) -> Option<Self> {
        if !latitude.is_finite() || !longitude.is_finite() {
            return None;
        }
        let lat_u = (latitude.clamp(-90.0, 90.0) * 1_000_000.0).round() as i32;
        let lon_u = (longitude.clamp(-180.0, 180.0) * 1_000_000.0).round() as i32;
        let accuracy = accuracy_meters.clamp(0, u16::MAX as i32) as u16;
        let heading = heading_degrees.map(|h| h.rem_euclid(360) as u16);
        let battery = battery_percent.map(|b| b.clamp(0, 100) as u8);
        let ttl = ttl_seconds.clamp(CREW_LOCATION_MIN_TTL_SECONDS as i32, u16::MAX as i32) as u16;
        Some(Self {
            latitude_microdegrees: lat_u,
            longitude_microdegrees: lon_u,
            accuracy_meters: accuracy,
            heading_degrees: heading,
            battery_percent: battery,
            ttl_seconds: ttl,
        })
    }

    pub fn latitude(&self) -> f64 {
        f64::from(self.latitude_microdegrees) / 1_000_000.0
    }

    pub fn longitude(&self) -> f64 {
        f64::from(self.longitude_microdegrees) / 1_000_000.0
    }

    pub fn encode(&self) -> [u8; CREW_LOCATION_WIRE_SIZE] {
        let mut out = [0u8; CREW_LOCATION_WIRE_SIZE];
        out[0..4].copy_from_slice(&self.latitude_microdegrees.to_be_bytes());
        out[4..8].copy_from_slice(&self.longitude_microdegrees.to_be_bytes());
        out[8..10].copy_from_slice(&self.accuracy_meters.to_be_bytes());
        out[10..12].copy_from_slice(
            &self
                .heading_degrees
                .unwrap_or(CREW_NO_HEADING)
                .to_be_bytes(),
        );
        out[12] = self.battery_percent.unwrap_or(CREW_NO_BATTERY);
        out[13..15].copy_from_slice(&self.ttl_seconds.to_be_bytes());
        out
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != CREW_LOCATION_WIRE_SIZE {
            return None;
        }
        let lat = i32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let lon = i32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        if !(-CREW_MAX_LAT_MICRODEGREES..=CREW_MAX_LAT_MICRODEGREES).contains(&lat)
            || !(-CREW_MAX_LON_MICRODEGREES..=CREW_MAX_LON_MICRODEGREES).contains(&lon)
        {
            return None;
        }
        let accuracy = u16::from_be_bytes([data[8], data[9]]);
        let raw_heading = u16::from_be_bytes([data[10], data[11]]);
        let heading = if raw_heading == CREW_NO_HEADING {
            None
        } else {
            Some(raw_heading % 360)
        };
        let raw_battery = data[12];
        let battery = if raw_battery == CREW_NO_BATTERY {
            None
        } else {
            Some(raw_battery.min(100))
        };
        let ttl = u16::from_be_bytes([data[13], data[14]]).max(CREW_LOCATION_MIN_TTL_SECONDS);
        Some(Self {
            latitude_microdegrees: lat,
            longitude_microdegrees: lon,
            accuracy_meters: accuracy,
            heading_degrees: heading,
            battery_percent: battery,
            ttl_seconds: ttl,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CrewCheckInStatus {
    Safe = 0,
    Moving = 1,
    AtMeetup = 2,
    NeedHelp = 3,
    Sos = 4,
}

impl CrewCheckInStatus {
    pub const fn wire_value(self) -> u8 {
        self as u8
    }

    pub const fn from_wire(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Safe),
            1 => Some(Self::Moving),
            2 => Some(Self::AtMeetup),
            3 => Some(Self::NeedHelp),
            4 => Some(Self::Sos),
            _ => None,
        }
    }

    pub const fn is_urgent(self) -> bool {
        matches!(self, Self::NeedHelp | Self::Sos)
    }

    pub fn fallback_text(self, battery_percent: Option<u8>) -> String {
        let base = match self {
            Self::Safe => "✅ Safe",
            Self::Moving => "🚶 On the move",
            Self::AtMeetup => "📍 At meetup",
            Self::NeedHelp => "⚠️ Need help",
            Self::Sos => "🆘 SOS — Need immediate assistance",
        };
        match battery_percent {
            Some(pct) => format!("{base} · {pct}%"),
            None => base.to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrewCheckInPayload {
    pub status: CrewCheckInStatus,
    pub battery_percent: Option<u8>,
}

impl CrewCheckInPayload {
    pub fn encode(&self) -> [u8; CREW_CHECKIN_WIRE_SIZE] {
        [
            self.status.wire_value(),
            self.battery_percent
                .map(|b| b.min(100))
                .unwrap_or(CREW_NO_BATTERY),
        ]
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != CREW_CHECKIN_WIRE_SIZE {
            return None;
        }
        let status = CrewCheckInStatus::from_wire(data[0])?;
        let battery = if data[1] == CREW_NO_BATTERY {
            None
        } else {
            Some(data[1].min(100))
        };
        Some(Self {
            status,
            battery_percent: battery,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrewTelemetry {
    pub location: Option<CrewLocationBeacon>,
    pub check_in: Option<CrewCheckInPayload>,
}

impl CrewTelemetry {
    pub fn new(
        location: Option<CrewLocationBeacon>,
        check_in: Option<CrewCheckInPayload>,
    ) -> Option<Self> {
        if location.is_none() && check_in.is_none() {
            None
        } else {
            Some(Self { location, check_in })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CrewRelativeVector {
    pub distance_meters: f64,
    pub bearing_degrees: f64,
    pub cardinal: CrewCardinal,
}

/// Offline great-circle haversine distance, true bearing (`[0, 360)`), and 8-point cardinal.
pub fn crew_relative_vector(
    from_lat: f64,
    from_lon: f64,
    to_lat: f64,
    to_lon: f64,
) -> CrewRelativeVector {
    let lat1 = from_lat.to_radians();
    let lat2 = to_lat.to_radians();
    let d_lat = (to_lat - from_lat).to_radians();
    let d_lon = (to_lon - from_lon).to_radians();

    let sin_dlat = (d_lat / 2.0).sin();
    let sin_dlon = (d_lon / 2.0).sin();
    let a = sin_dlat * sin_dlat + lat1.cos() * lat2.cos() * sin_dlon * sin_dlon;
    let distance = EARTH_RADIUS_METERS * 2.0 * a.sqrt().atan2((1.0 - a).max(0.0).sqrt());

    let y = d_lon.sin() * lat2.cos();
    let x = lat1.cos() * lat2.sin() - lat1.sin() * lat2.cos() * d_lon.cos();
    let bearing = (y.atan2(x).to_degrees() + 360.0) % 360.0;
    let idx = ((((bearing + 22.5) % 360.0) / 45.0) as usize) % 8;
    let cardinal = match idx {
        0 => CrewCardinal::N,
        1 => CrewCardinal::NE,
        2 => CrewCardinal::E,
        3 => CrewCardinal::SE,
        4 => CrewCardinal::S,
        5 => CrewCardinal::SW,
        6 => CrewCardinal::W,
        _ => CrewCardinal::NW,
    };
    CrewRelativeVector {
        distance_meters: distance,
        bearing_degrees: bearing,
        cardinal,
    }
}

// ---------------------------------------------------------------------------
// Signing Preimages (v2/v3 canonical + v1/v2 iOS legacy compatibility)
// ---------------------------------------------------------------------------

pub fn group_message_signing_content_v2(
    group_id: &[u8; GROUP_ID_LENGTH],
    epoch: u32,
    message_id: &str,
    sender_nickname: &str,
    timestamp_ms: i64,
    content: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        GROUP_MSG_SIGNING_DOMAIN_V2.len()
            + GROUP_ID_LENGTH
            + 4
            + 4
            + message_id.len()
            + 4
            + sender_nickname.len()
            + 8
            + 4
            + content.len(),
    );
    out.extend_from_slice(GROUP_MSG_SIGNING_DOMAIN_V2);
    out.extend_from_slice(group_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&(message_id.len() as u32).to_be_bytes());
    out.extend_from_slice(message_id.as_bytes());
    out.extend_from_slice(&(sender_nickname.len() as u32).to_be_bytes());
    out.extend_from_slice(sender_nickname.as_bytes());
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out.extend_from_slice(&(content.len() as u32).to_be_bytes());
    out.extend_from_slice(content.as_bytes());
    out
}

pub fn group_message_legacy_signing_content_v1(
    group_id: &[u8; GROUP_ID_LENGTH],
    epoch: u32,
    message_id: &str,
    timestamp_ms: i64,
    content: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        GROUP_MSG_SIGNING_DOMAIN_V1.len()
            + GROUP_ID_LENGTH
            + 4
            + message_id.len()
            + 8
            + content.len(),
    );
    out.extend_from_slice(GROUP_MSG_SIGNING_DOMAIN_V1);
    out.extend_from_slice(group_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(message_id.as_bytes());
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out.extend_from_slice(content.as_bytes());
    out
}

pub fn crew_telemetry_signing_content(
    group_id: &[u8; GROUP_ID_LENGTH],
    epoch: u32,
    message_id: &str,
    timestamp_ms: i64,
    location_bytes: Option<&[u8]>,
    check_in_bytes: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let loc = location_bytes.unwrap_or(&[]);
    let chk = check_in_bytes.unwrap_or(&[]);
    if loc.len() > u8::MAX as usize || chk.len() > u8::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(
        CREW_TELEMETRY_SIGNING_DOMAIN.len()
            + GROUP_ID_LENGTH
            + 4
            + message_id.len()
            + 8
            + 1
            + loc.len()
            + 1
            + chk.len(),
    );
    out.extend_from_slice(CREW_TELEMETRY_SIGNING_DOMAIN);
    out.extend_from_slice(group_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(message_id.as_bytes());
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out.push(loc.len() as u8);
    out.extend_from_slice(loc);
    out.push(chk.len() as u8);
    out.extend_from_slice(chk);
    Some(out)
}

pub fn group_nostr_binding_content(
    sender_signing_key: &[u8; 32],
    nostr_pubkey: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(GROUP_NOSTR_BINDING_DOMAIN.len() + 64);
    out.extend_from_slice(GROUP_NOSTR_BINDING_DOMAIN);
    out.extend_from_slice(sender_signing_key);
    out.extend_from_slice(nostr_pubkey);
    out
}

pub fn group_state_carries_admin_fields(group: &BitchatGroup, signer_fingerprint: &str) -> bool {
    signer_fingerprint != group.creator_fingerprint
        || group.admin_fingerprints.len() != 1
        || group.admin_fingerprints[0] != group.creator_fingerprint
        || group.crew_mode_enabled
}

pub fn group_admin_digest(admins: &[String]) -> [u8; 32] {
    let mut sorted: Vec<&str> = admins.iter().map(String::as_str).collect();
    crate::compact_sort_unstable_by(&mut sorted, |a, b| a.cmp(b));
    sha256(sorted.join(",").as_bytes())
}

pub fn group_state_signing_content_v3(
    group: &BitchatGroup,
    key: &[u8; GROUP_KEY_LENGTH],
    signer_fingerprint: &str,
) -> Option<Vec<u8>> {
    let roster = encode_group_roster(&group.members)?;
    let routing = encode_group_routing(&group.members).unwrap_or_default();
    let mut out =
        Vec::with_capacity(GROUP_STATE_SIGNING_DOMAIN_V3.len() + GROUP_ID_LENGTH + 4 + 32 * 7 + 1);
    out.extend_from_slice(GROUP_STATE_SIGNING_DOMAIN_V3);
    out.extend_from_slice(&group.group_id);
    out.extend_from_slice(&group.epoch.to_be_bytes());
    out.extend_from_slice(&sha256(key));
    out.extend_from_slice(&sha256(&roster));
    out.extend_from_slice(&sha256(group.name.as_bytes()));
    out.extend_from_slice(&sha256(group.creator_fingerprint.as_bytes()));
    out.extend_from_slice(&group_admin_digest(&group.admin_fingerprints));
    out.extend_from_slice(&sha256(signer_fingerprint.as_bytes()));
    out.push(u8::from(group.crew_mode_enabled));
    out.extend_from_slice(&sha256(&routing));
    Some(out)
}

pub fn group_state_legacy_signing_content(
    group: &BitchatGroup,
    key: &[u8; GROUP_KEY_LENGTH],
    signer_fingerprint: &str,
) -> Option<Vec<u8>> {
    let roster = encode_group_roster(&group.members)?;
    let key_hash = sha256(key);
    let roster_hash = sha256(&roster);
    let name_hash = sha256(group.name.as_bytes());
    let mut out = Vec::with_capacity(200);
    if !group_state_carries_admin_fields(group, signer_fingerprint) {
        out.extend_from_slice(GROUP_STATE_SIGNING_DOMAIN_V1);
        out.extend_from_slice(&group.group_id);
        out.extend_from_slice(&group.epoch.to_be_bytes());
        out.extend_from_slice(&key_hash);
        out.extend_from_slice(&roster_hash);
        out.extend_from_slice(&name_hash);
    } else {
        out.extend_from_slice(GROUP_STATE_SIGNING_DOMAIN_V2);
        out.extend_from_slice(&group.group_id);
        out.extend_from_slice(&group.epoch.to_be_bytes());
        out.extend_from_slice(&key_hash);
        out.extend_from_slice(&roster_hash);
        out.extend_from_slice(&name_hash);
        out.extend_from_slice(&group_admin_digest(&group.admin_fingerprints));
        out.extend_from_slice(&sha256(signer_fingerprint.as_bytes()));
        out.push(u8::from(group.crew_mode_enabled));
    }
    Some(out)
}

pub fn group_key_sync_signing_content(
    group_id: &[u8; GROUP_ID_LENGTH],
    current_epoch: u32,
    observed_epoch: u32,
    requester_fingerprint: &str,
    timestamp_ms: i64,
) -> Option<Vec<u8>> {
    let requester = decode_fixed_hex_32(requester_fingerprint)?;
    let mut out =
        Vec::with_capacity(GROUP_KEYSYNC_SIGNING_DOMAIN.len() + GROUP_ID_LENGTH + 4 + 4 + 32 + 8);
    out.extend_from_slice(GROUP_KEYSYNC_SIGNING_DOMAIN);
    out.extend_from_slice(group_id);
    out.extend_from_slice(&current_epoch.to_be_bytes());
    out.extend_from_slice(&observed_epoch.to_be_bytes());
    out.extend_from_slice(&requester);
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    Some(out)
}

// ---------------------------------------------------------------------------
// GroupStatePayload & GroupKeySyncRequest Wire Codecs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupStatePayload {
    pub group: BitchatGroup,
    pub key: [u8; GROUP_KEY_LENGTH],
    pub signer_fingerprint: String,
    pub ios_legacy_signature: Option<[u8; 64]>,
    pub signature: [u8; 64],
}

impl GroupStatePayload {
    /// Returns `true` if this state carries a v3 signature (`TLV 0x0C`).
    pub fn has_signature_v3(&self) -> bool {
        self.signature != [0u8; 64]
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        let roster = encode_group_roster(&self.group.members)?;
        let creator = decode_fixed_hex_32(&self.group.creator_fingerprint)?;
        let legacy_sig = self.ios_legacy_signature.as_ref();
        if legacy_sig.is_none() && !self.has_signature_v3() {
            return None;
        }
        let epoch_bytes = self.group.epoch.to_be_bytes();
        let routing = if self.has_signature_v3() {
            encode_group_routing(&self.group.members)
        } else {
            None
        };
        let carries_admin = group_state_carries_admin_fields(&self.group, &self.signer_fingerprint);
        let admins_bytes = if carries_admin {
            Some(encode_group_admins(&self.group.admin_fingerprints)?)
        } else {
            None
        };
        let signer_bytes = if carries_admin {
            Some(decode_fixed_hex_32(&self.signer_fingerprint)?)
        } else {
            None
        };
        let crew_byte = [u8::from(self.group.crew_mode_enabled)];

        let mut fields: Vec<(u8, &[u8])> = Vec::with_capacity(12);
        fields.push((STATE_FIELD_GROUP_ID, &self.group.group_id));
        fields.push((STATE_FIELD_NAME, self.group.name.as_bytes()));
        fields.push((STATE_FIELD_KEY, &self.key));
        fields.push((STATE_FIELD_EPOCH, &epoch_bytes));
        fields.push((STATE_FIELD_ROSTER, &roster));
        fields.push((STATE_FIELD_CREATOR, &creator));
        if let Some(leg) = legacy_sig {
            fields.push((STATE_FIELD_IOS_LEGACY_SIG, leg));
        }
        if let Some(ref r) = routing {
            fields.push((STATE_FIELD_ROUTING, r));
        }
        if carries_admin {
            fields.push((STATE_FIELD_ADMINS, admins_bytes.as_deref()?));
            fields.push((STATE_FIELD_SIGNER, signer_bytes.as_ref()?));
            fields.push((STATE_FIELD_CREW_MODE, &crew_byte));
        }
        if self.has_signature_v3() {
            fields.push((STATE_FIELD_SIGNATURE_V3, &self.signature));
        }
        encode_group_tlv(&fields).ok()
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        let fields = parse_group_tlv(data)?;
        let mut seen_known = [false; 13];
        let mut values: [Option<&[u8]>; 13] = [None; 13];
        for f in &fields {
            if (STATE_FIELD_GROUP_ID..=STATE_FIELD_SIGNATURE_V3).contains(&f.field_type) {
                let idx = f.field_type as usize;
                if seen_known[idx] {
                    return None;
                }
                seen_known[idx] = true;
                values[idx] = Some(&f.value);
            }
        }

        let group_id: [u8; GROUP_ID_LENGTH] =
            values[STATE_FIELD_GROUP_ID as usize]?.try_into().ok()?;
        let name = std::str::from_utf8(values[STATE_FIELD_NAME as usize]?)
            .ok()?
            .to_string();
        let key: [u8; GROUP_KEY_LENGTH] = values[STATE_FIELD_KEY as usize]?.try_into().ok()?;
        let epoch_arr: [u8; 4] = values[STATE_FIELD_EPOCH as usize]?.try_into().ok()?;
        let epoch = u32::from_be_bytes(epoch_arr);
        let creator_raw = values[STATE_FIELD_CREATOR as usize]?;
        if creator_raw.len() != 32 {
            return None;
        }
        let creator = hex::encode(creator_raw);
        let ios_legacy_signature: Option<[u8; 64]> =
            match values[STATE_FIELD_IOS_LEGACY_SIG as usize] {
                Some(raw) => {
                    let arr: [u8; 64] = raw.try_into().ok()?;
                    if arr == [0u8; 64] {
                        return None;
                    }
                    Some(arr)
                }
                None => None,
            };
        let (signature, has_v3_sig) = match values[STATE_FIELD_SIGNATURE_V3 as usize] {
            Some(raw) => {
                let arr: [u8; 64] = raw.try_into().ok()?;
                if arr == [0u8; 64] {
                    return None;
                }
                (arr, true)
            }
            None => {
                // Rolling-upgrade compatibility: accept v1/v2 payloads carrying TLV 0x07 without 0x0C.
                ios_legacy_signature?;
                ([0u8; 64], false)
            }
        };
        let raw_roster = values[STATE_FIELD_ROSTER as usize]?;
        let mut members = decode_group_roster(raw_roster)?;
        if encode_group_roster(&members).as_deref() != Some(raw_roster) {
            return None;
        }
        if let Some(raw_routing) = values[STATE_FIELD_ROUTING as usize] {
            if has_v3_sig {
                let routes = decode_group_routing(raw_routing)?;
                for m in &mut members {
                    m.nostr_pubkey_hex = routes.get(&m.fingerprint).cloned();
                }
                // Reject repeated, unknown, or reordered routing entries.
                if encode_group_routing(&members).as_deref() != Some(raw_routing) {
                    return None;
                }
            }
            // Rolling-upgrade rule: drop unsigned `0x08` memberRouting when `0x0C` is absent.
        }

        let raw_admins = match values[STATE_FIELD_ADMINS as usize] {
            Some(b) => decode_group_admins(b)?,
            None => vec![creator.clone()],
        };
        let mut admins = Vec::with_capacity(raw_admins.len());
        let mut seen_admins = HashSet::with_capacity(raw_admins.len());
        for a in raw_admins {
            if !seen_admins.insert(a.clone()) {
                return None;
            }
            admins.push(a);
        }

        let signer_fingerprint = match values[STATE_FIELD_SIGNER as usize] {
            Some(b) => {
                if b.len() != 32 {
                    return None;
                }
                hex::encode(b)
            }
            None => creator.clone(),
        };

        let crew_mode_enabled = match values[STATE_FIELD_CREW_MODE as usize] {
            Some(b) => match b {
                [0x00] => false,
                [0x01] => true,
                _ => return None,
            },
            None => false,
        };

        let group = BitchatGroup {
            group_id,
            name,
            epoch,
            members,
            creator_fingerprint: creator,
            admin_fingerprints: admins,
            crew_mode_enabled,
        };
        if !group.is_well_formed() {
            return None;
        }
        Some(Self {
            group,
            key,
            signer_fingerprint,
            ios_legacy_signature,
            signature,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupKeySyncRequest {
    pub group_id: [u8; GROUP_ID_LENGTH],
    pub current_epoch: u32,
    pub observed_epoch: u32,
    pub requester_fingerprint: String,
    pub timestamp_ms: i64,
    pub signature: [u8; 64],
}

impl GroupKeySyncRequest {
    pub fn encode(&self) -> Option<Vec<u8>> {
        let requester = decode_fixed_hex_32(&self.requester_fingerprint)?;
        let cur = self.current_epoch.to_be_bytes();
        let obs = self.observed_epoch.to_be_bytes();
        let ts = self.timestamp_ms.to_be_bytes();
        let tlv = encode_group_tlv(&[
            (KEYSYNC_FIELD_GROUP_ID, &self.group_id),
            (KEYSYNC_FIELD_CURRENT_EPOCH, &cur),
            (KEYSYNC_FIELD_OBSERVED_EPOCH, &obs),
            (KEYSYNC_FIELD_REQUESTER, &requester),
            (KEYSYNC_FIELD_TIMESTAMP, &ts),
            (KEYSYNC_FIELD_SIGNATURE, &self.signature),
        ])
        .ok()?;
        let mut out = Vec::with_capacity(GROUP_KEYSYNC_MAGIC.len() + tlv.len());
        out.extend_from_slice(GROUP_KEYSYNC_MAGIC);
        out.extend_from_slice(&tlv);
        Some(out)
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        let rest = data.strip_prefix(GROUP_KEYSYNC_MAGIC)?;
        let fields = parse_group_tlv(rest)?;
        let mut group_id: Option<[u8; GROUP_ID_LENGTH]> = None;
        let mut current_epoch: Option<u32> = None;
        let mut observed_epoch: Option<u32> = None;
        let mut requester: Option<String> = None;
        let mut timestamp_ms: Option<i64> = None;
        let mut signature: Option<[u8; 64]> = None;

        for f in fields {
            match f.field_type {
                KEYSYNC_FIELD_GROUP_ID => {
                    if group_id.is_some() {
                        return None;
                    }
                    group_id = Some(f.value.try_into().ok()?);
                }
                KEYSYNC_FIELD_CURRENT_EPOCH => {
                    if current_epoch.is_some() {
                        return None;
                    }
                    let arr: [u8; 4] = f.value.try_into().ok()?;
                    current_epoch = Some(u32::from_be_bytes(arr));
                }
                KEYSYNC_FIELD_OBSERVED_EPOCH => {
                    if observed_epoch.is_some() {
                        return None;
                    }
                    let arr: [u8; 4] = f.value.try_into().ok()?;
                    observed_epoch = Some(u32::from_be_bytes(arr));
                }
                KEYSYNC_FIELD_REQUESTER => {
                    if requester.is_some() || f.value.len() != 32 {
                        return None;
                    }
                    requester = Some(hex::encode(&f.value));
                }
                KEYSYNC_FIELD_TIMESTAMP => {
                    if timestamp_ms.is_some() {
                        return None;
                    }
                    let arr: [u8; 8] = f.value.try_into().ok()?;
                    timestamp_ms = Some(i64::from_be_bytes(arr));
                }
                KEYSYNC_FIELD_SIGNATURE => {
                    if signature.is_some() {
                        return None;
                    }
                    signature = Some(f.value.try_into().ok()?);
                }
                _ => {}
            }
        }

        Some(Self {
            group_id: group_id?,
            current_epoch: current_epoch?,
            observed_epoch: observed_epoch?,
            requester_fingerprint: requester?,
            timestamp_ms: timestamp_ms?,
            signature: signature?,
        })
    }
}
