use std::sync::Mutex;

use bitchat_crypto as crypto;
use bitchat_protocol as proto;
use bitchat_wire as wire;
use serde_json::{Map, Value};

use crate::crypto::CryptoError;

fn map_wifi_err(err: crypto::WiFiBulkCryptoError) -> CryptoError {
    match err {
        crypto::WiFiBulkCryptoError::InvalidKeyLength
        | crypto::WiFiBulkCryptoError::InvalidDigestLength => CryptoError::InvalidKeyLength,
        crypto::WiFiBulkCryptoError::PayloadTooLarge => CryptoError::MessageTooLarge,
        crypto::WiFiBulkCryptoError::EmptyPayload
        | crypto::WiFiBulkCryptoError::MalformedFrame
        | crypto::WiFiBulkCryptoError::SequenceMismatch => CryptoError::InvalidCiphertext,
        crypto::WiFiBulkCryptoError::AuthenticationFailed
        | crypto::WiFiBulkCryptoError::DigestMismatch => CryptoError::DecryptionFailed,
    }
}

/// Computes effective Tri-Band `PeerCapabilities` bitmask (`Stealth` unconditionally returns `0`).
#[uniffi::export]
pub fn triband_effective_capabilities(
    uwb_hardware_supported: bool,
    uwb_enabled: bool,
    wifi_bulk_enabled: bool,
    lora_enabled: bool,
    lora_connected: bool,
    stealth_mode: bool,
) -> u64 {
    let mode = if stealth_mode {
        proto::PrivacyMode::Stealth
    } else {
        proto::PrivacyMode::Everyday
    };
    proto::effective_triband_capabilities(
        uwb_hardware_supported,
        uwb_enabled,
        wifi_bulk_enabled,
        lora_enabled,
        lora_connected,
        mode,
    )
    .raw_value()
}

/// Tri-Band stateless crypto & framing dispatcher (`op`: `"uwb_sas"`, `"wifi_bulk_auth_proof"`,
/// `"wifi_bulk_seal"`, `"wifi_bulk_open"`, `"lora_kiss_encode"`, `"lora_meshtastic_encode"`,
/// `"lora_meshtastic_decode"`). Binary fields are lowercase hex strings in JSON.
#[uniffi::export]
pub fn triband_op_json(op: String, input_json: String) -> Result<String, CryptoError> {
    let v: Value = serde_json::from_str(&input_json).map_err(|_| CryptoError::InvalidState)?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
    let hex_field = |k: &str| hex::decode(s(k)).map_err(|_| CryptoError::InvalidState);
    let mut out = Map::new();
    match op.as_str() {
        "uwb_sas" => {
            let sas = crypto::derive_uwb_short_auth_code(
                s("local_fingerprint"),
                s("remote_fingerprint"),
                &hex_field("local_nonce_hex")?,
                &hex_field("remote_nonce_hex")?,
                &hex_field("local_token_hex")?,
                &hex_field("remote_token_hex")?,
            );
            out.insert("sas_code".into(), Value::String(sas));
        }
        "wifi_bulk_auth_proof" => {
            let key: [u8; wire::WIFI_BULK_TRANSFER_KEY_BYTES] = hex_field("transfer_key_hex")?
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength)?;
            let proof =
                crypto::wifi_bulk_receiver_auth_proof(&key, s("transfer_id"), s("service_token"));
            out.insert("proof_hex".into(), Value::String(hex::encode(proof)));
        }
        "wifi_bulk_seal" => {
            let chunk_size = match v.get("chunk_size") {
                None | Some(Value::Null) => crypto::WIFI_BULK_DEFAULT_CHUNK_SIZE,
                Some(val) => val
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or(CryptoError::InvalidState)?,
            };
            let sealed = crypto::wifi_bulk_seal_stream(
                &hex_field("payload_hex")?,
                &hex_field("transfer_key_hex")?,
                s("transfer_id"),
                &hex_field("payload_sha256_hex")?,
                chunk_size,
            )
            .map_err(map_wifi_err)?;
            out.insert("stream_hex".into(), Value::String(hex::encode(sealed)));
        }
        "wifi_bulk_open" => {
            let expected_size = v
                .get("expected_size")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(CryptoError::MessageTooLarge)?;
            let plain = crypto::wifi_bulk_open_stream(
                &hex_field("stream_hex")?,
                &hex_field("transfer_key_hex")?,
                s("transfer_id"),
                &hex_field("expected_sha256_hex")?,
                expected_size,
            )
            .map_err(map_wifi_err)?;
            out.insert("payload_hex".into(), Value::String(hex::encode(plain)));
        }
        "lora_kiss_encode" => {
            let cmd = match v.get("command") {
                None | Some(Value::Null) => 0u8,
                Some(val) => val
                    .as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or(CryptoError::InvalidState)?,
            };
            let frame = wire::kiss_encode(&hex_field("payload_hex")?, cmd);
            out.insert("frame_hex".into(), Value::String(hex::encode(frame)));
        }
        "lora_meshtastic_encode" => {
            let packet_id = match v.get("packet_id") {
                None | Some(Value::Null) => 1u32,
                Some(val) => val
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(CryptoError::InvalidState)?,
            };
            let channel = match v.get("channel") {
                None | Some(Value::Null) => 0u32,
                Some(val) => val
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(CryptoError::InvalidState)?,
            };
            let hop_limit = match v.get("hop_limit") {
                None | Some(Value::Null) => 3u32,
                Some(val) => val
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(CryptoError::InvalidState)?,
            };
            let encoded = wire::meshtastic_encode_to_radio(
                &hex_field("payload_hex")?,
                packet_id,
                channel,
                hop_limit,
            )
            .ok_or(CryptoError::InvalidState)?;
            out.insert("frame_hex".into(), Value::String(hex::encode(encoded)));
        }
        "lora_meshtastic_decode" => {
            let decoded = wire::meshtastic_decode_from_radio(&hex_field("frame_hex")?);
            if let Some(bytes) = decoded {
                out.insert("payload_hex".into(), Value::String(hex::encode(bytes)));
            }
        }
        _ => return Err(CryptoError::InvalidState),
    }
    Ok(Value::Object(out).to_string())
}

#[derive(Default, uniffi::Object)]
pub struct UwbProximitySession {
    inner: Mutex<proto::UwbProximitySession>,
}

#[uniffi::export]
impl UwbProximitySession {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    /// Drives UWB proximity verification (`op`: `"begin"`, `"accepts_reply"`, `"token_exchanged"`,
    /// `"distance"`, `"confirm_sas"`, `"cancel"`, `"reset_for_panic"`).
    pub fn command_json(&self, req_json: String) -> String {
        let Ok(v) = serde_json::from_str::<Value>(&req_json) else {
            return r#"{"ok":false}"#.to_string();
        };
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let mut guard = self.inner.lock().unwrap();
        let mut out = Map::new();
        out.insert("ok".into(), Value::Bool(true));
        match s("op") {
            "begin" => {
                let Ok(nonce_vec) = hex::decode(s("local_nonce_hex")) else {
                    return r#"{"ok":false}"#.to_string();
                };
                let Ok(nonce): Result<[u8; 16], _> = nonce_vec.try_into() else {
                    return r#"{"ok":false}"#.to_string();
                };
                guard.begin_verification(
                    s("peer_id").to_owned(),
                    s("remote_fingerprint").to_owned(),
                    nonce,
                );
            }
            "accepts_reply" => {
                let accepted = hex::decode(s("reply_nonce_hex"))
                    .ok()
                    .and_then(|b| <[u8; 16]>::try_from(b).ok())
                    .is_some_and(|n| guard.accepts_reply_nonce(s("peer_id"), &n));
                out.insert("accepted".into(), Value::Bool(accepted));
            }
            "token_exchanged" => {
                out.insert(
                    "ok".into(),
                    Value::Bool(guard.on_token_exchanged(s("peer_id"), s("sas_code").to_owned())),
                );
            }
            "distance" => {
                let meters = v
                    .get("distance_meters")
                    .and_then(Value::as_f64)
                    .unwrap_or(-1.0) as f32;
                let now_ms = v.get("now_ms").and_then(Value::as_u64).unwrap_or(0);
                match guard.record_distance_sample(s("peer_id"), meters, now_ms) {
                    proto::UwbVerificationState::Idle => {
                        out.insert("state".into(), Value::String("idle".into()));
                    }
                    proto::UwbVerificationState::AwaitingToken { peer_id } => {
                        out.insert("state".into(), Value::String("awaiting_token".into()));
                        out.insert("peer_id".into(), Value::String(peer_id.clone()));
                    }
                    proto::UwbVerificationState::Ranging {
                        peer_id,
                        consecutive_close_samples,
                        required_samples,
                        ..
                    } => {
                        out.insert("state".into(), Value::String("ranging".into()));
                        out.insert("peer_id".into(), Value::String(peer_id.clone()));
                        out.insert(
                            "consecutive_close_samples".into(),
                            Value::from(*consecutive_close_samples as u64),
                        );
                        out.insert(
                            "required_samples".into(),
                            Value::from(*required_samples as u64),
                        );
                    }
                    proto::UwbVerificationState::ReadyToConfirm {
                        peer_id,
                        fingerprint,
                        sas_code,
                        ..
                    } => {
                        out.insert("state".into(), Value::String("ready_to_confirm".into()));
                        out.insert("peer_id".into(), Value::String(peer_id.clone()));
                        out.insert("fingerprint".into(), Value::String(fingerprint.clone()));
                        out.insert("sas_code".into(), Value::String(sas_code.clone()));
                    }
                    proto::UwbVerificationState::Failed { reason } => {
                        out.insert("state".into(), Value::String("failed".into()));
                        out.insert("reason".into(), Value::String(reason.clone()));
                    }
                }
            }
            "confirm_sas" => {
                let fp = guard.confirm_sas(s("sas_code")).map(|(_, fp)| fp);
                out.insert("ok".into(), Value::Bool(fp.is_some()));
                if let Some(f) = fp {
                    out.insert("verified_fingerprint".into(), Value::String(f));
                }
            }
            "cancel" => {
                guard.cancel_or_timeout(
                    v.get("reason")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                );
            }
            "reset_for_panic" => {
                guard.reset_for_panic();
            }
            _ => {
                out.insert("ok".into(), Value::Bool(false));
            }
        }
        Value::Object(out).to_string()
    }
}

#[derive(uniffi::Object)]
pub struct LoRaRelayEngine {
    inner: Mutex<proto::LoRaRelayEngine>,
}

#[uniffi::export]
impl LoRaRelayEngine {
    /// `preset_code`: `0=LongFast, 1=MediumFast, 2=ShortFast`. `protocol_code`: `0=Meshtastic, 1=RnodeKiss`.
    #[uniffi::constructor]
    pub fn new(preset_code: u8, protocol_code: u8) -> Self {
        let preset = match preset_code {
            1 => wire::LoRaRegionPreset::MediumFast,
            2 => wire::LoRaRegionPreset::ShortFast,
            _ => wire::LoRaRegionPreset::LongFast,
        };
        let protocol = match protocol_code {
            1 => wire::LoRaRadioProtocol::RnodeKiss,
            _ => wire::LoRaRadioProtocol::Meshtastic,
        };
        Self {
            inner: Mutex::new(proto::LoRaRelayEngine::new(preset, protocol)),
        }
    }

    /// Drives the LoRa relay engine (`op`: `"enqueue"`, `"drain"`, `"ingest_chunk"`,
    /// `"airtime_utilization"`, `"reset_for_panic"`).
    pub fn command_json(&self, req_json: String) -> String {
        let Ok(v) = serde_json::from_str::<Value>(&req_json) else {
            return r#"{"ok":false}"#.to_string();
        };
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let now_ms = v.get("now_ms").and_then(Value::as_u64).unwrap_or(0);
        let mut guard = self.inner.lock().unwrap();
        let mut out = Map::new();
        match s("op") {
            "enqueue" => {
                let admitted = hex::decode(s("raw_packet_hex"))
                    .ok()
                    .and_then(|raw| wire::decode(&raw).ok())
                    .is_some_and(|pkt| guard.enqueue_from_mesh(&pkt, now_ms));
                out.insert("ok".into(), Value::Bool(admitted));
            }
            "drain" => {
                let chunks: Vec<Value> = guard
                    .drain_due_frames(now_ms)
                    .into_iter()
                    .map(|t| Value::String(hex::encode(t.chunk_bytes)))
                    .collect();
                out.insert("ok".into(), Value::Bool(true));
                out.insert("chunks_hex".into(), Value::Array(chunks));
            }
            "ingest_chunk" => {
                let packet_hex = hex::decode(s("chunk_hex"))
                    .ok()
                    .and_then(|raw| guard.ingest_air_chunk(&raw, now_ms))
                    .and_then(|pkt| wire::encode(&pkt, false).ok())
                    .map(hex::encode);
                out.insert("ok".into(), Value::Bool(packet_hex.is_some()));
                if let Some(h) = packet_hex {
                    out.insert("raw_packet_hex".into(), Value::String(h));
                }
            }
            "airtime_utilization" => {
                out.insert("ok".into(), Value::Bool(true));
                out.insert(
                    "utilization".into(),
                    Value::from(guard.airtime_utilization(now_ms)),
                );
            }
            "reset_for_panic" => {
                guard.reset_for_panic();
                out.insert("ok".into(), Value::Bool(true));
            }
            _ => {
                out.insert("ok".into(), Value::Bool(false));
            }
        }
        Value::Object(out).to_string()
    }
}
