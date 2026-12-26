//! Sans-I/O Tri-Band Radio Fabric state machines (Band 1 UWB, Band 2 P2P Wi-Fi Bulk,
//! Band 3 LoRa Bridge, and Tri-Band Stealth Mode hard-disable policy) matching iOS
//! `UWBRangingService.swift`, `WiFiBulkTransferService.swift`, `LoRaBridgeService.swift`,
//! and `TriBandRadioCoordinator.swift`.

use std::collections::{HashMap, HashSet, VecDeque};

use bitchat_wire::{
    decode as decode_packet, encode as encode_packet, lora_encode_raw_payload,
    lora_stable_packet_id, meshtastic_decode_from_radio_message, meshtastic_encode_want_config,
    BitchatPacket, LoRaChunkFrame, LoRaRadioProtocol, LoRaReassemblyBuffer, LoRaRegionPreset,
    MeshtasticFromRadioMessage, MessageType, PeerCapabilities, WiFiBulkDeclineReason,
    WiFiBulkOfferPayload, LORA_CHUNK_MAX_ENCODED_PACKET_BYTES,
};

use crate::privacy::PrivacyMode;

// ---------------------------------------------------------------------------
// Tri-Band Stealth Hard-Disable Policy
// ---------------------------------------------------------------------------

/// Computes effective advertised `PeerCapabilities` bits for UWB, Wi-Fi Bulk, and LoRa.
/// `PrivacyMode::Stealth` unconditionally strips all three Tri-Band capability bits.
pub fn effective_triband_capabilities(
    uwb_hardware_supported: bool,
    uwb_enabled: bool,
    wifi_bulk_enabled: bool,
    lora_enabled: bool,
    lora_connected: bool,
    privacy_mode: PrivacyMode,
) -> PeerCapabilities {
    if privacy_mode == PrivacyMode::Stealth {
        return PeerCapabilities::EMPTY;
    }
    let mut bits = 0u64;
    if uwb_hardware_supported && uwb_enabled {
        bits |= PeerCapabilities::UWB_RANGING.raw_value();
    }
    if wifi_bulk_enabled {
        bits |= PeerCapabilities::WIFI_BULK.raw_value();
    }
    if lora_enabled && lora_connected {
        bits |= PeerCapabilities::LORA_BRIDGE.raw_value();
    }
    PeerCapabilities(bits)
}

// ---------------------------------------------------------------------------
// Band 1: UWB Proximity Verification & Ranging Policy State Machine
// ---------------------------------------------------------------------------

pub const UWB_MAX_VERIFICATION_DISTANCE_METERS: f32 = 0.35;
pub const UWB_REQUIRED_CONSECUTIVE_SAMPLES: usize = 3;
pub const UWB_CONVERGENCE_WINDOW_MS: u64 = 4_000;
pub const UWB_SAMPLE_TTL_MS: u64 = 10_000;
pub const UWB_MAX_ACTIVE_SESSIONS: usize = 6;
pub const UWB_TOKEN_EXCHANGE_TIMEOUT_MS: u64 = 8_000;
pub const UWB_CREW_RADAR_PUBLISH_MIN_INTERVAL_MS: u64 = 100;

#[derive(Debug, Default, Clone, PartialEq)]
pub enum UwbVerificationState {
    #[default]
    Idle,
    AwaitingToken {
        peer_id: String,
    },
    Ranging {
        peer_id: String,
        distance_meters: Option<f32>,
        consecutive_close_samples: usize,
        required_samples: usize,
    },
    ReadyToConfirm {
        peer_id: String,
        fingerprint: String,
        measured_distance_meters: f32,
        sas_code: String,
    },
    Failed {
        reason: String,
    },
}

/// Sans-I/O UWB proximity convergence, retired-nonce anti-replay, and Crew Radar throttle tracker.
#[derive(Debug, Default, Clone)]
pub struct UwbProximitySession {
    state: UwbVerificationState,
    active_peer_id: Option<String>,
    active_fingerprint: Option<String>,
    active_local_nonce: Option<[u8; 16]>,
    active_sas_code: Option<String>,
    close_sample_timestamps_ms: Vec<u64>,
    retired_nonces_by_peer: HashMap<String, HashSet<[u8; 16]>>,
    last_crew_publish_ms: HashMap<String, u64>,
}

impl UwbProximitySession {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state(&self) -> &UwbVerificationState {
        &self.state
    }

    pub fn begin_verification(
        &mut self,
        peer_id: String,
        remote_fingerprint: String,
        local_nonce: [u8; 16],
    ) {
        self.retire_active_nonce();
        self.active_peer_id = Some(peer_id.clone());
        self.active_fingerprint = Some(remote_fingerprint);
        self.active_local_nonce = Some(local_nonce);
        self.active_sas_code = None;
        self.close_sample_timestamps_ms.clear();
        self.state = UwbVerificationState::AwaitingToken { peer_id };
    }

    /// Validates a reciprocal `in_reply_to_nonce`: rejects retired or mismatched nonces.
    pub fn accepts_reply_nonce(&self, peer_id: &str, reply_to_nonce: &[u8; 16]) -> bool {
        if self
            .retired_nonces_by_peer
            .get(peer_id)
            .is_some_and(|set| set.contains(reply_to_nonce))
        {
            return false;
        }
        self.active_peer_id.as_deref() == Some(peer_id)
            && self.active_local_nonce.as_ref() == Some(reply_to_nonce)
    }

    /// Transitions from `AwaitingToken` to `Ranging` once remote token + SAS code are computed.
    pub fn on_token_exchanged(&mut self, peer_id: &str, sas_code: String) -> bool {
        if self.active_peer_id.as_deref() != Some(peer_id) {
            return false;
        }
        if !matches!(&self.state, UwbVerificationState::AwaitingToken { peer_id: p } if p == peer_id)
        {
            return false;
        }
        self.retire_active_nonce();
        self.active_local_nonce = None;
        self.active_sas_code = Some(sas_code);
        self.close_sample_timestamps_ms.clear();
        self.state = UwbVerificationState::Ranging {
            peer_id: peer_id.to_string(),
            distance_meters: None,
            consecutive_close_samples: 0,
            required_samples: UWB_REQUIRED_CONSECUTIVE_SAMPLES,
        };
        true
    }

    /// Feeds a UWB distance reading (`meters`) at `now_ms`. Reaches `ReadyToConfirm` iff
    /// 3 consecutive readings `<= 0.35m` arrive within the 4-second convergence window.
    pub fn record_distance_sample(
        &mut self,
        peer_id: &str,
        distance_meters: f32,
        now_ms: u64,
    ) -> &UwbVerificationState {
        if self.active_peer_id.as_deref() != Some(peer_id) {
            return &self.state;
        }
        if matches!(
            self.state,
            UwbVerificationState::Idle
                | UwbVerificationState::AwaitingToken { .. }
                | UwbVerificationState::ReadyToConfirm { .. }
                | UwbVerificationState::Failed { .. }
        ) {
            return &self.state;
        }
        if !distance_meters.is_finite() || distance_meters < 0.0 {
            return &self.state;
        }

        if distance_meters <= UWB_MAX_VERIFICATION_DISTANCE_METERS {
            self.close_sample_timestamps_ms
                .retain(|&ts| now_ms.saturating_sub(ts) <= UWB_CONVERGENCE_WINDOW_MS);
            self.close_sample_timestamps_ms.push(now_ms);
        } else {
            self.close_sample_timestamps_ms.clear();
        }

        let count = self.close_sample_timestamps_ms.len();
        if count >= UWB_REQUIRED_CONSECUTIVE_SAMPLES {
            if let (Some(fp), Some(sas)) = (
                self.active_fingerprint.clone(),
                self.active_sas_code.clone(),
            ) {
                self.state = UwbVerificationState::ReadyToConfirm {
                    peer_id: peer_id.to_string(),
                    fingerprint: fp,
                    measured_distance_meters: distance_meters,
                    sas_code: sas,
                };
                return &self.state;
            }
        }
        self.state = UwbVerificationState::Ranging {
            peer_id: peer_id.to_string(),
            distance_meters: Some(distance_meters),
            consecutive_close_samples: count,
            required_samples: UWB_REQUIRED_CONSECUTIVE_SAMPLES,
        };
        &self.state
    }

    /// Confirms the 6-digit SAS code displayed on both phones and consumes the proof.
    pub fn confirm_sas(&mut self, confirmed_sas: &str) -> Option<(String, String)> {
        let (peer_id, fp) = match &self.state {
            UwbVerificationState::ReadyToConfirm {
                peer_id,
                fingerprint,
                sas_code,
                ..
            } if sas_code == confirmed_sas => (peer_id.clone(), fingerprint.clone()),
            _ => return None,
        };
        self.retire_active_nonce();
        self.reset_active();
        Some((peer_id, fp))
    }

    /// Cancels or times out the current attempt, retiring its nonce so late replies are rejected.
    pub fn cancel_or_timeout(&mut self, failure_reason: Option<String>) {
        self.retire_active_nonce();
        self.active_peer_id = None;
        self.active_fingerprint = None;
        self.active_local_nonce = None;
        self.active_sas_code = None;
        self.close_sample_timestamps_ms.clear();
        self.state = match failure_reason {
            Some(reason) => UwbVerificationState::Failed { reason },
            None => UwbVerificationState::Idle,
        };
    }

    /// Enforces 10 Hz (`100ms`) Crew Radar UI publish throttle per peer.
    pub fn should_publish_crew_sample(&mut self, peer_id: &str, now_ms: u64) -> bool {
        if let Some(&last) = self.last_crew_publish_ms.get(peer_id) {
            if now_ms.saturating_sub(last) < UWB_CREW_RADAR_PUBLISH_MIN_INTERVAL_MS {
                return false;
            }
        }
        self.last_crew_publish_ms
            .insert(peer_id.to_string(), now_ms);
        true
    }

    pub fn is_sample_fresh(sample_ts_ms: u64, now_ms: u64) -> bool {
        now_ms.saturating_sub(sample_ts_ms) <= UWB_SAMPLE_TTL_MS
    }

    pub fn reset_for_panic(&mut self) {
        self.reset_active();
        self.retired_nonces_by_peer.clear();
        self.last_crew_publish_ms.clear();
    }

    fn retire_active_nonce(&mut self) {
        if let (Some(peer), Some(nonce)) = (self.active_peer_id.as_ref(), self.active_local_nonce) {
            self.retired_nonces_by_peer
                .entry(peer.clone())
                .or_default()
                .insert(nonce);
        }
    }

    fn reset_active(&mut self) {
        self.active_peer_id = None;
        self.active_fingerprint = None;
        self.active_local_nonce = None;
        self.active_sas_code = None;
        self.close_sample_timestamps_ms.clear();
        self.state = UwbVerificationState::Idle;
    }
}

// ---------------------------------------------------------------------------
// Band 2: P2P Wi-Fi Bulk Transfer Admission & BLE Fallback Policy
// ---------------------------------------------------------------------------

pub const WIFI_BULK_THRESHOLD_BYTES: usize = 16 * 1024;
pub const WIFI_BULK_MAX_CONCURRENT_TRANSFERS: usize = 4;
pub const WIFI_BULK_OFFER_TIMEOUT_MS: u64 = 2_500;
pub const WIFI_BULK_TRANSFER_TIMEOUT_MS: u64 = 30_000;
pub const WIFI_BULK_MAX_TOTAL_INBOUND_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WiFiBulkInboundDecision {
    Accept,
    Decline(WiFiBulkDeclineReason),
}

/// Evaluates whether an outbound private file should opportunistically upgrade to P2P Wi-Fi Bulk.
pub const fn should_attempt_wifi_bulk_upgrade(
    payload_bytes: usize,
    wifi_bulk_enabled: bool,
    privacy_mode: PrivacyMode,
    peer_advertises_wifi_bulk: bool,
    has_established_noise_session: bool,
    active_transfer_count: usize,
) -> bool {
    if matches!(privacy_mode, PrivacyMode::Stealth) {
        return false;
    }
    wifi_bulk_enabled
        && peer_advertises_wifi_bulk
        && has_established_noise_session
        && payload_bytes >= WIFI_BULK_THRESHOLD_BYTES
        && active_transfer_count < WIFI_BULK_MAX_CONCURRENT_TRANSFERS
}

/// Evaluates an inbound `WiFiBulkOfferPayload` fail-closed against Stealth Mode, policy auth,
/// payload limits, concurrency cap, and aggregate 4 MiB memory budget.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_wifi_bulk_inbound_offer(
    offer: &WiFiBulkOfferPayload,
    wifi_bulk_enabled: bool,
    privacy_mode: PrivacyMode,
    peer_authorized: bool,
    active_transfer_count: usize,
    current_inbound_bytes: usize,
    max_single_file_bytes: usize,
) -> WiFiBulkInboundDecision {
    if matches!(privacy_mode, PrivacyMode::Stealth) || !wifi_bulk_enabled {
        return WiFiBulkInboundDecision::Decline(WiFiBulkDeclineReason::Disabled);
    }
    if !peer_authorized {
        return WiFiBulkInboundDecision::Decline(WiFiBulkDeclineReason::RejectedByPolicy);
    }
    let size = offer.payload_size as usize;
    if size == 0 || size > max_single_file_bytes {
        return WiFiBulkInboundDecision::Decline(WiFiBulkDeclineReason::PayloadTooLarge);
    }
    if active_transfer_count >= WIFI_BULK_MAX_CONCURRENT_TRANSFERS
        || current_inbound_bytes.saturating_add(size) > WIFI_BULK_MAX_TOTAL_INBOUND_BYTES
    {
        return WiFiBulkInboundDecision::Decline(WiFiBulkDeclineReason::Busy);
    }
    WiFiBulkInboundDecision::Accept
}

// ---------------------------------------------------------------------------
// Band 3: LoRa Relay Policy, Meshtastic Handshake & Airtime Engine
// ---------------------------------------------------------------------------

pub const LORA_MAX_GROUP_PAYLOAD_BYTES: usize = 1200;
pub const LORA_MAX_COURIER_PAYLOAD_BYTES: usize = 1536;
pub const LORA_MAX_COMPACT_MESSAGE_BYTES: usize = 768;
pub const LORA_MAX_BRIDGED_INBOUND_TTL: u8 = 3;
pub const LORA_MAX_PENDING_OUTBOUND_PACKETS: usize = 24;
pub const LORA_MAX_TRACKED_PACKET_IDS: usize = 512;
pub const LORA_AIRTIME_WINDOW_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LoRaTrafficPriority {
    Critical = 0,
    High = 1,
    Normal = 2,
}

/// Evaluates whether a `MessageType` and TTL can be admitted onto LoRa, returning
/// `(priority, max_encoded_bytes)`. Rejects fragments, files, voice, sync, announces, pings.
pub const fn lora_admission_rule(
    msg_type: MessageType,
    ttl: u8,
) -> Option<(LoRaTrafficPriority, usize)> {
    if ttl == 0 {
        return None;
    }
    match msg_type {
        MessageType::GroupMessage => {
            Some((LoRaTrafficPriority::Critical, LORA_MAX_GROUP_PAYLOAD_BYTES))
        }
        MessageType::CourierEnvelope => {
            Some((LoRaTrafficPriority::High, LORA_MAX_COURIER_PAYLOAD_BYTES))
        }
        MessageType::NoiseEncrypted => {
            Some((LoRaTrafficPriority::High, LORA_MAX_COMPACT_MESSAGE_BYTES))
        }
        MessageType::Message | MessageType::BoardPost => {
            Some((LoRaTrafficPriority::Normal, LORA_MAX_COMPACT_MESSAGE_BYTES))
        }
        MessageType::Announce
        | MessageType::AnnounceV2
        | MessageType::Leave
        | MessageType::RequestSync
        | MessageType::NoiseHandshake
        | MessageType::Fragment
        | MessageType::FileTransfer
        | MessageType::PrekeyBundle
        | MessageType::Ping
        | MessageType::Pong
        | MessageType::NostrCarrier
        | MessageType::VoiceFrame => None,
    }
}

/// Clamps an inbound LoRa packet's TTL to `<= LORA_MAX_BRIDGED_INBOUND_TTL (3)` so LoRa
/// bridges never cause excessive local BLE flooding.
pub const fn lora_clamp_inbound_ttl(ttl: u8) -> u8 {
    if ttl > LORA_MAX_BRIDGED_INBOUND_TTL {
        LORA_MAX_BRIDGED_INBOUND_TTL
    } else {
        ttl
    }
}

/// Pure Meshtastic BLE PhoneAPI config handshake state machine (`want_config_id` -> `config_complete_id`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MeshtasticSessionHandshake {
    pending_device_id: Option<String>,
    pending_config_id: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshtasticHandshakeAction {
    pub should_continue_draining: bool,
    pub completed_device_id: Option<String>,
    pub private_app_payload: Option<Vec<u8>>,
}

impl MeshtasticSessionHandshake {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_awaiting_config(&self) -> bool {
        self.pending_config_id.is_some()
    }

    pub fn begin(&mut self, device_id: String, nonce: u32) -> Vec<u8> {
        let nz = if nonce == 0 { 1 } else { nonce };
        self.pending_device_id = Some(device_id);
        self.pending_config_id = Some(nz);
        meshtastic_encode_want_config(nz)
    }

    pub fn process_from_radio(&mut self, bytes: &[u8]) -> MeshtasticHandshakeAction {
        if bytes.is_empty() {
            return MeshtasticHandshakeAction {
                should_continue_draining: false,
                completed_device_id: None,
                private_app_payload: None,
            };
        }
        let Some(msg) = meshtastic_decode_from_radio_message(bytes) else {
            return MeshtasticHandshakeAction {
                should_continue_draining: true,
                completed_device_id: None,
                private_app_payload: None,
            };
        };
        match msg {
            MeshtasticFromRadioMessage::ConfigComplete(id) => {
                if self.pending_config_id == Some(id) {
                    self.pending_config_id = None;
                    let completed = self.pending_device_id.take();
                    MeshtasticHandshakeAction {
                        should_continue_draining: true,
                        completed_device_id: completed,
                        private_app_payload: None,
                    }
                } else {
                    MeshtasticHandshakeAction {
                        should_continue_draining: true,
                        completed_device_id: None,
                        private_app_payload: None,
                    }
                }
            }
            MeshtasticFromRadioMessage::PrivateAppPayload(payload) => MeshtasticHandshakeAction {
                should_continue_draining: true,
                completed_device_id: None,
                private_app_payload: Some(payload),
            },
            MeshtasticFromRadioMessage::Other => MeshtasticHandshakeAction {
                should_continue_draining: true,
                completed_device_id: None,
                private_app_payload: None,
            },
        }
    }

    pub fn reset(&mut self) {
        self.pending_device_id = None;
        self.pending_config_id = None;
    }
}

#[derive(Debug, Clone)]
struct OutboundLoRaEntry {
    priority: LoRaTrafficPriority,
    enqueued_at_ms: u64,
    remaining_chunks: VecDeque<LoRaChunkFrame>,
}

/// Outbound LoRa chunk ready for BLE write (Meshtastic `ToRadio` or RNode KISS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoRaOutboundTransmission {
    pub outer_frame_id: u32,
    pub chunk_bytes: Vec<u8>,
    pub protocol: LoRaRadioProtocol,
}

/// Sans-I/O LoRa relay engine: 3-tier priority admission, 24-packet queue, 512-entry loop dedup,
/// 60-second rolling airtime budget, chunk reassembly, and inbound TTL clamping (`<= 3`).
#[derive(Debug, Clone)]
pub struct LoRaRelayEngine {
    preset: LoRaRegionPreset,
    protocol: LoRaRadioProtocol,
    reassembler: LoRaReassemblyBuffer,
    seen_order: VecDeque<u32>,
    seen_set: HashSet<u32>,
    outbound_queue: Vec<OutboundLoRaEntry>,
    sent_frame_timestamps_ms: VecDeque<u64>,
    next_outer_frame_id: u32,
    packets_bridged_outbound: u64,
    packets_bridged_inbound: u64,
}

impl LoRaRelayEngine {
    pub fn new(preset: LoRaRegionPreset, protocol: LoRaRadioProtocol) -> Self {
        Self {
            preset,
            protocol,
            reassembler: LoRaReassemblyBuffer::new(),
            seen_order: VecDeque::new(),
            seen_set: HashSet::new(),
            outbound_queue: Vec::new(),
            sent_frame_timestamps_ms: VecDeque::new(),
            next_outer_frame_id: 1,
            packets_bridged_outbound: 0,
            packets_bridged_inbound: 0,
        }
    }

    pub fn set_preset(&mut self, preset: LoRaRegionPreset) {
        self.preset = preset;
    }

    pub fn set_protocol(&mut self, protocol: LoRaRadioProtocol) {
        self.protocol = protocol;
    }

    pub fn pending_outbound_count(&self) -> usize {
        self.outbound_queue.len()
    }

    pub fn packets_bridged_outbound(&self) -> u64 {
        self.packets_bridged_outbound
    }

    pub fn packets_bridged_inbound(&self) -> u64 {
        self.packets_bridged_inbound
    }

    /// Rolling 60-second airtime utilization fraction in `[0.0, 1.0]`.
    pub fn airtime_utilization(&self, now_ms: u64) -> f64 {
        let active = self
            .sent_frame_timestamps_ms
            .iter()
            .filter(|&&ts| now_ms.saturating_sub(ts) <= LORA_AIRTIME_WINDOW_MS)
            .count();
        let cap = self.preset.max_frames_per_minute().max(1);
        (active as f64 / cap as f64).min(1.0)
    }

    /// Evaluates a mesh `BitchatPacket` and enqueues its LoRa chunk frames if admitted & unseen.
    pub fn enqueue_from_mesh(&mut self, packet: &BitchatPacket, now_ms: u64) -> bool {
        let Some(msg_type) = MessageType::from_u8(packet.packet_type) else {
            return false;
        };
        let Some((priority, max_bytes)) = lora_admission_rule(msg_type, packet.ttl) else {
            return false;
        };
        let Ok(raw) = encode_packet(packet, false) else {
            return false;
        };
        let cap = max_bytes.min(LORA_CHUNK_MAX_ENCODED_PACKET_BYTES);
        if raw.is_empty() || raw.len() > cap {
            return false;
        }
        let packet_id = lora_stable_packet_id(packet);
        if self.seen_set.contains(&packet_id) {
            return false;
        }
        let Some(frames) =
            lora_encode_raw_payload(&raw, self.preset.max_air_frame_bytes(), Some(packet_id))
        else {
            return false;
        };

        if self.outbound_queue.len() >= LORA_MAX_PENDING_OUTBOUND_PACKETS {
            // Evict lowest-priority (highest enum value), oldest entry if strictly lower priority
            if let Some((drop_idx, _)) = self
                .outbound_queue
                .iter()
                .enumerate()
                .max_by_key(|(_, e)| (e.priority, std::cmp::Reverse(e.enqueued_at_ms)))
            {
                if self.outbound_queue[drop_idx].priority > priority {
                    self.outbound_queue.remove(drop_idx);
                } else {
                    return false;
                }
            }
        }
        // Only once it is really queued: a packet refused by a full queue may be offered again.
        self.mark_seen_packet_id(packet_id);
        let pos = self
            .outbound_queue
            .iter()
            .position(|e| (e.priority, e.enqueued_at_ms) > (priority, now_ms))
            .unwrap_or(self.outbound_queue.len());
        self.outbound_queue.insert(
            pos,
            OutboundLoRaEntry {
                priority,
                enqueued_at_ms: now_ms,
                remaining_chunks: frames.into(),
            },
        );
        true
    }

    /// Drains as many outbound LoRa frames as permitted by the rolling 60-second airtime budget.
    pub fn drain_due_frames(&mut self, now_ms: u64) -> Vec<LoRaOutboundTransmission> {
        self.prune_airtime(now_ms);
        let max_per_min = self.preset.max_frames_per_minute();
        let mut out = Vec::new();

        while self.sent_frame_timestamps_ms.len() < max_per_min && !self.outbound_queue.is_empty() {
            let chunk_opt = self.outbound_queue[0].remaining_chunks.pop_front();
            let finished_packet = self.outbound_queue[0].remaining_chunks.is_empty();
            if finished_packet {
                self.outbound_queue.remove(0);
                self.packets_bridged_outbound += 1;
            }
            let Some(chunk) = chunk_opt else {
                continue;
            };
            let Some(chunk_bytes) = chunk.encode() else {
                continue;
            };
            let outer_id = self.next_outer_frame_id;
            self.next_outer_frame_id = self.next_outer_frame_id.wrapping_add(1).max(1);
            self.sent_frame_timestamps_ms.push_back(now_ms);
            out.push(LoRaOutboundTransmission {
                outer_frame_id: outer_id,
                chunk_bytes,
                protocol: self.protocol,
            });
        }
        out
    }

    /// Ingests raw LoRa chunk bytes received from the external radio, returning a decoded,
    /// admission-checked, loop-checked, TTL-clamped (`<= 3`) `BitchatPacket` when reassembly completes.
    pub fn ingest_air_chunk(&mut self, chunk_bytes: &[u8], now_ms: u64) -> Option<BitchatPacket> {
        let frame = LoRaChunkFrame::decode(chunk_bytes)?;
        if self.seen_set.contains(&frame.packet_id) {
            return None;
        }
        let raw_packet = self.reassembler.insert(frame, now_ms)?;
        let mut packet = decode_packet(&raw_packet).ok()?;
        let msg_type = MessageType::from_u8(packet.packet_type)?;
        let (_, max_bytes) = lora_admission_rule(msg_type, packet.ttl)?;
        let cap = max_bytes.min(LORA_CHUNK_MAX_ENCODED_PACKET_BYTES);
        if raw_packet.is_empty() || raw_packet.len() > cap {
            return None;
        }
        let packet_id = lora_stable_packet_id(&packet);
        if !self.mark_seen_packet_id(packet_id) {
            return None;
        }
        packet.ttl = lora_clamp_inbound_ttl(packet.ttl);
        self.packets_bridged_inbound += 1;
        Some(packet)
    }

    pub fn clear_queues(&mut self) {
        self.outbound_queue.clear();
        self.reassembler.reset();
    }

    pub fn reset_for_panic(&mut self) {
        self.clear_queues();
        self.seen_order.clear();
        self.seen_set.clear();
        self.sent_frame_timestamps_ms.clear();
        self.packets_bridged_outbound = 0;
        self.packets_bridged_inbound = 0;
    }

    fn prune_airtime(&mut self, now_ms: u64) {
        while let Some(&front) = self.sent_frame_timestamps_ms.front() {
            if now_ms.saturating_sub(front) > LORA_AIRTIME_WINDOW_MS {
                self.sent_frame_timestamps_ms.pop_front();
            } else {
                break;
            }
        }
    }

    fn mark_seen_packet_id(&mut self, id: u32) -> bool {
        if !self.seen_set.insert(id) {
            return false;
        }
        self.seen_order.push_back(id);
        while self.seen_order.len() > LORA_MAX_TRACKED_PACKET_IDS {
            if let Some(evicted) = self.seen_order.pop_front() {
                self.seen_set.remove(&evicted);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uwb_convergence_retired_nonce_and_sas_confirmation() {
        let mut uwb = UwbProximitySession::new();
        let nonce = [0xAA; 16];
        uwb.begin_verification("peer1".into(), "fp1".into(), nonce);
        assert!(uwb.accepts_reply_nonce("peer1", &nonce));
        assert!(uwb.on_token_exchanged("peer1", "123 456".into()));

        // Two close readings then one far resets streak
        uwb.record_distance_sample("peer1", 0.20, 1_000);
        uwb.record_distance_sample("peer1", 0.30, 1_500);
        uwb.record_distance_sample("peer1", 0.80, 2_000);
        assert!(matches!(
            uwb.state(),
            UwbVerificationState::Ranging {
                consecutive_close_samples: 0,
                ..
            }
        ));

        // 3 consecutive close readings within 4s -> ReadyToConfirm
        uwb.record_distance_sample("peer1", 0.25, 3_000);
        uwb.record_distance_sample("peer1", 0.20, 3_500);
        uwb.record_distance_sample("peer1", 0.15, 4_000);
        assert!(matches!(
            uwb.state(),
            UwbVerificationState::ReadyToConfirm { .. }
        ));

        // Wrong SAS rejected, right SAS consumes & retires nonce
        assert!(uwb.confirm_sas("000 000").is_none());
        assert_eq!(
            uwb.confirm_sas("123 456"),
            Some(("peer1".into(), "fp1".into()))
        );
        assert!(!uwb.accepts_reply_nonce("peer1", &nonce));
    }

    #[test]
    fn lora_relay_priority_airtime_budget_loop_dedup_and_ttl_clamp() {
        let mut engine =
            LoRaRelayEngine::new(LoRaRegionPreset::LongFast, LoRaRadioProtocol::Meshtastic);
        let mk_pkt = |msg_type: MessageType, ttl: u8, payload: &[u8]| BitchatPacket {
            version: 1,
            packet_type: msg_type.as_u8(),
            sender_id: vec![1; 8],
            recipient_id: None,
            timestamp: 1_750_000_000_000,
            payload: payload.to_vec(),
            signature: None,
            ttl,
            route: None,
            is_rsr: false,
            wire_payload: None,
        };

        // Ineligible packet types rejected
        assert!(!engine.enqueue_from_mesh(&mk_pkt(MessageType::VoiceFrame, 5, b"v"), 100));
        assert!(!engine.enqueue_from_mesh(&mk_pkt(MessageType::Fragment, 5, b"f"), 100));

        // Normal then Critical -> Critical drains first
        assert!(engine.enqueue_from_mesh(&mk_pkt(MessageType::Message, 7, b"chat"), 100));
        assert!(engine.enqueue_from_mesh(&mk_pkt(MessageType::GroupMessage, 7, b"sos!"), 101));
        let drained = engine.drain_due_frames(105);
        assert_eq!(drained.len(), 2);

        // Echoing our own bridged frame back from LoRa is dropped by loop dedup!
        assert!(engine
            .ingest_air_chunk(&drained[0].chunk_bytes, 110)
            .is_none());

        // Fresh remote LoRa packet is decoded and clamped to TTL <= 3!
        let mut remote_engine =
            LoRaRelayEngine::new(LoRaRegionPreset::LongFast, LoRaRadioProtocol::RnodeKiss);
        let received = remote_engine
            .ingest_air_chunk(&drained[0].chunk_bytes, 110)
            .unwrap();
        assert_eq!(received.packet_type, MessageType::GroupMessage.as_u8());
        assert_eq!(received.ttl, LORA_MAX_BRIDGED_INBOUND_TTL);
    }
}
