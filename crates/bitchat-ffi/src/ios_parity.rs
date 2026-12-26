//! Compact UniFFI 0.33 exports for:
//! - Courier Store-and-Forward & Kind-1401 Bridge Drop engines (`CourierPrekeyCoordinator`)
//! - One-Time Prekey Lifecycle stores (`CourierPrekeyCoordinator`)
//! - BLE Notification Stream Assembler & Transport-Layer Policies (`BleTransportPolicyEngine`)
//! - Section 3 & Section 4 stateful stores & stateless utilities (`UtilitiesStateStore`,
//!   `ios_parity_op_json`)

use std::sync::Mutex;

use bitchat_crypto as crypto;
use bitchat_nostr as nostr;
use bitchat_protocol as proto;
use bitchat_wire as wire;
use serde_json::{Map, Value};

use crate::crypto::CryptoError;

fn parse_hex32(v: &Value, key: &str) -> Result<[u8; 32], CryptoError> {
    let raw = v
        .get(key)
        .and_then(Value::as_str)
        .ok_or(CryptoError::InvalidState)?;
    let bytes = hex::decode(raw).map_err(|_| CryptoError::InvalidKeyLength)?;
    bytes.try_into().map_err(|_| CryptoError::InvalidKeyLength)
}

fn parse_hex16(v: &Value, key: &str) -> Result<[u8; 16], CryptoError> {
    let raw = v
        .get(key)
        .and_then(Value::as_str)
        .ok_or(CryptoError::InvalidState)?;
    let bytes = hex::decode(raw).map_err(|_| CryptoError::InvalidKeyLength)?;
    bytes.try_into().map_err(|_| CryptoError::InvalidKeyLength)
}

fn parse_hex8(v: &Value, key: &str) -> Result<[u8; 8], CryptoError> {
    let raw = v
        .get(key)
        .and_then(Value::as_str)
        .ok_or(CryptoError::InvalidState)?;
    let bytes = hex::decode(raw).map_err(|_| CryptoError::InvalidKeyLength)?;
    bytes.try_into().map_err(|_| CryptoError::InvalidKeyLength)
}

fn parse_tag_list(v: &Value, key: &str) -> Vec<[u8; 16]> {
    let mut out = Vec::new();
    if let Some(arr) = v.get(key).and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                if let Ok(bytes) = hex::decode(s) {
                    if let Ok(tag) = <[u8; 16]>::try_from(bytes) {
                        out.push(tag);
                    }
                }
            }
        }
    }
    out
}

fn parse_str_list(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn parse_opt_hex32(v: &Value, key: &str) -> Result<Option<[u8; 32]>, CryptoError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let bytes = hex::decode(s).map_err(|_| CryptoError::InvalidKeyLength)?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidKeyLength)?;
            Ok(Some(arr))
        }
        Some(_) => Err(CryptoError::InvalidKeyLength),
    }
}

fn parse_courier_envelope(v: &Value) -> Result<wire::CourierEnvelope, CryptoError> {
    let tag = parse_hex16(v, "recipient_tag_hex")?;
    let expiry_ms = v
        .get("expiry_ms")
        .and_then(Value::as_u64)
        .ok_or(CryptoError::InvalidState)?;
    let ct = hex::decode(
        v.get("ciphertext_hex")
            .and_then(Value::as_str)
            .ok_or(CryptoError::InvalidState)?,
    )
    .map_err(|_| CryptoError::InvalidCiphertext)?;
    let copies = match v.get("copies") {
        None | Some(Value::Null) => 1u8,
        Some(val) => val
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(CryptoError::InvalidState)?,
    };
    let prekey_id = match v.get("prekey_id") {
        None | Some(Value::Null) => None,
        Some(val) => Some(
            val.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(CryptoError::InvalidState)?,
        ),
    };
    Ok(wire::CourierEnvelope::new(
        tag, expiry_ms, ct, copies, prekey_id,
    ))
}

fn encode_courier_envelope_val(env: &wire::CourierEnvelope) -> Value {
    let mut m = Map::new();
    m.insert(
        "recipient_tag_hex".into(),
        Value::String(hex::encode(env.recipient_tag)),
    );
    m.insert("expiry_ms".into(), Value::from(env.expiry_ms));
    m.insert(
        "ciphertext_hex".into(),
        Value::String(hex::encode(&env.ciphertext)),
    );
    m.insert("copies".into(), Value::from(env.copies));
    if let Some(pkid) = env.prekey_id {
        m.insert("prekey_id".into(), Value::from(pkid));
    }
    Value::Object(m)
}

fn parse_msg_type(v: &Value, key: &str) -> Result<wire::MessageType, CryptoError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(wire::MessageType::Message),
        Some(val) => {
            let raw = val
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
                .ok_or(CryptoError::InvalidState)?;
            wire::MessageType::from_u8(raw).ok_or(CryptoError::InvalidState)
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Stateless iOS Parity & Utilities Dispatcher
// ---------------------------------------------------------------------------

/// Stateless dispatcher exposing Section 3 drift helpers, Courier/Prekey Noise_X sealing,
/// and Section 4 cross-platform utilities (`peer_id_parse`, `sealed_envelope_seal`/`open`,
/// `xchacha20_seal`/`open`, `blossom_cache_filename`, `parse_extended_command`, `parse_pay_args`,
/// `extract_lightning_tokens`, `normalize_lightning_uri`, `parse_action_emote`,
/// `is_valid_action_name`, `plan_silent_block`, `safe_unblock_nostr`, `fragment_chunk_size_mtu`,
/// `nostr_filter_named`, `event_verification_fingerprint`, `custom_relay_scheme`,
/// `noise_normalize_slot_key`, `nip17_self_copy_wire_mode`, `courier_seal_v1`/`open_v1`,
/// `prekey_seal_v2`/`open_v2`, `prekey_prologue`, `bridge_drop_dedup_key`).
#[uniffi::export]
pub fn ios_parity_op_json(op: String, input_json: String) -> Result<String, CryptoError> {
    let v: Value = serde_json::from_str(&input_json).map_err(|_| CryptoError::InvalidState)?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
    let mut out = Map::new();

    match op.as_str() {
        "fragment_chunk_size_mtu" => {
            let mtu = match v.get("mtu") {
                None | Some(Value::Null) => 512usize,
                Some(val) => val
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or(CryptoError::InvalidState)?,
            };
            let has_recipient = v
                .get("has_recipient")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let route_hops = match v.get("route_hops") {
                None | Some(Value::Null) => None,
                Some(val) => Some(
                    val.as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or(CryptoError::InvalidState)?,
                ),
            };
            let size =
                wire::compute_outbound_fragment_data_size_with_mtu(mtu, has_recipient, route_hops);
            out.insert(
                "chunk_size".into(),
                size.map_or(Value::Null, |n| Value::from(n as u64)),
            );
        }
        "noise_normalize_slot_key" => {
            out.insert(
                "slot_key".into(),
                Value::String(crypto::normalize_noise_slot_key(s("peer_id"))),
            );
        }
        "custom_relay_scheme" => {
            out.insert(
                "scheme".into(),
                Value::String(nostr::default_relay_scheme_for_host(s("raw")).to_owned()),
            );
        }
        "nostr_filter_named" => {
            let kind = s("filter");
            let since = v.get("since").and_then(Value::as_i64);
            let limit = match v.get("limit") {
                None | Some(Value::Null) => None,
                Some(val) => Some(
                    val.as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or(CryptoError::InvalidState)?,
                ),
            };
            let filter = match kind {
                "gift_wraps_for" => nostr::NostrFilter::gift_wraps_for(s("pubkey"), since, limit),
                "geohash_ephemeral" => {
                    nostr::NostrFilter::geohash_ephemeral(s("geohash"), since, limit)
                }
                "geohash_notes" => {
                    nostr::NostrFilter::geohash_notes(parse_str_list(&v, "geohashes"), since, limit)
                }
                "geohash_feed" => {
                    nostr::NostrFilter::geohash_feed(parse_str_list(&v, "geohashes"), since, limit)
                }
                "author_notes" => {
                    nostr::NostrFilter::author_notes(parse_str_list(&v, "pubkeys"), since, limit)
                }
                "author_profiles" => {
                    nostr::NostrFilter::author_profiles(parse_str_list(&v, "pubkeys"), limit)
                }
                "bridge_rendezvous" => {
                    nostr::NostrFilter::bridge_rendezvous(parse_str_list(&v, "cells"), since, limit)
                }
                "courier_drops" => nostr::NostrFilter::courier_drops(
                    parse_str_list(&v, "recipient_tags_hex"),
                    since,
                    limit,
                ),
                _ => return Err(CryptoError::InvalidState),
            };
            return serde_json::to_string(&filter.to_json_value())
                .map_err(|_| CryptoError::InvalidState);
        }
        "event_verification_fingerprint" => {
            let ev = nostr::NostrEvent::from_json(s("event_json"))
                .map_err(|_| CryptoError::InvalidState)?;
            let fp = nostr::event_verification_fingerprint(&ev);
            out.insert("fingerprint_hex".into(), Value::String(hex::encode(fp)));
        }
        "nip17_self_copy_wire_mode" => {
            let ev = nostr::create_nip17_self_copy_with_wire_mode(
                s("content"),
                s("recipient_pubkey_hex"),
                s("sender_private_key_hex"),
                v.get("original_message_id").and_then(Value::as_str),
                v.get("peer_wire_mode").and_then(Value::as_str),
                v.get("now_unix_secs").and_then(Value::as_i64).unwrap_or(0),
            )
            .map_err(|_| CryptoError::CryptographicFailure)?;
            let json = ev
                .to_json()
                .map_err(|_| CryptoError::CryptographicFailure)?;
            out.insert("event_json".into(), Value::String(json));
        }
        "prekey_prologue" => {
            let prekey_id = v
                .get("prekey_id")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(CryptoError::InvalidState)?;
            let pk = parse_hex32(&v, "recipient_static_key_hex")?;
            out.insert(
                "prologue_hex".into(),
                Value::String(hex::encode(crypto::prekey_envelope_prologue(
                    prekey_id, &pk,
                ))),
            );
        }
        "courier_seal_v1" => {
            let sender = crypto::X25519Keypair::from_private_key(
                &hex::decode(s("sender_private_key_hex"))
                    .map_err(|_| CryptoError::InvalidKeyLength)?,
            )?;
            let recipient = parse_hex32(&v, "recipient_static_key_hex")?;
            let pt = hex::decode(s("plaintext_hex")).map_err(|_| CryptoError::InvalidState)?;
            let ct = crypto::seal_courier_payload(&sender, &recipient, &pt)?;
            out.insert("ciphertext_hex".into(), Value::String(hex::encode(ct)));
        }
        "courier_open_v1" => {
            let recipient = crypto::X25519Keypair::from_private_key(
                &hex::decode(s("recipient_private_key_hex"))
                    .map_err(|_| CryptoError::InvalidKeyLength)?,
            )?;
            let ct =
                hex::decode(s("ciphertext_hex")).map_err(|_| CryptoError::InvalidCiphertext)?;
            let (pt, sender_pk) = crypto::open_courier_payload(&recipient, &ct)?;
            out.insert("plaintext_hex".into(), Value::String(hex::encode(pt)));
            out.insert(
                "sender_static_key_hex".into(),
                Value::String(hex::encode(sender_pk)),
            );
        }
        "prekey_seal_v2" => {
            let sender = crypto::X25519Keypair::from_private_key(
                &hex::decode(s("sender_private_key_hex"))
                    .map_err(|_| CryptoError::InvalidKeyLength)?,
            )?;
            let prekey_pub = parse_hex32(&v, "recipient_prekey_public_key_hex")?;
            let static_pub = parse_hex32(&v, "recipient_static_key_hex")?;
            let prekey_id = v
                .get("prekey_id")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(CryptoError::InvalidState)?;
            let pt = hex::decode(s("plaintext_hex")).map_err(|_| CryptoError::InvalidState)?;
            let ct =
                crypto::seal_prekey_payload(&sender, &prekey_pub, prekey_id, &static_pub, &pt)?;
            out.insert("ciphertext_hex".into(), Value::String(hex::encode(ct)));
        }
        "prekey_open_v2" => {
            let prekey = crypto::X25519Keypair::from_private_key(
                &hex::decode(s("recipient_prekey_private_key_hex"))
                    .map_err(|_| CryptoError::InvalidKeyLength)?,
            )?;
            let static_pub = parse_hex32(&v, "recipient_static_key_hex")?;
            let prekey_id = v
                .get("prekey_id")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(CryptoError::InvalidState)?;
            let ct =
                hex::decode(s("ciphertext_hex")).map_err(|_| CryptoError::InvalidCiphertext)?;
            let (pt, sender_pk) =
                crypto::open_prekey_payload(&prekey, prekey_id, &static_pub, &ct)?;
            out.insert("plaintext_hex".into(), Value::String(hex::encode(pt)));
            out.insert(
                "sender_static_key_hex".into(),
                Value::String(hex::encode(sender_pk)),
            );
        }
        "bridge_drop_dedup_key" => {
            let pk = parse_hex32(&v, "recipient_static_key_hex")?;
            out.insert(
                "dedup_key".into(),
                Value::String(proto::bridge_drop_sender_dedup_key(s("message_id"), &pk)),
            );
        }
        "peer_id_parse" => {
            let parsed = wire::UnifiedPeerId::parse(s("raw"));
            out.insert(
                "prefix".into(),
                Value::String(parsed.prefix.as_str().to_owned()),
            );
            out.insert("bare".into(), Value::String(parsed.bare.clone()));
            out.insert("canonical".into(), Value::String(parsed.canonical_string()));
            out.insert(
                "short_hex".into(),
                parsed.to_short_hex().map_or(Value::Null, Value::String),
            );
            out.insert("is_nostr".into(), Value::Bool(parsed.is_nostr()));
            out.insert("is_group".into(), Value::Bool(parsed.is_group()));
            out.insert("is_bridge".into(), Value::Bool(parsed.is_bridge()));
        }
        "sealed_envelope_seal" => {
            let magic = hex::decode(s("magic_hex")).map_err(|_| CryptoError::InvalidState)?;
            let key = parse_hex32(&v, "key_hex")?;
            let aad = hex::decode(s("aad_hex")).map_err(|_| CryptoError::InvalidState)?;
            let pt = hex::decode(s("plaintext_hex")).map_err(|_| CryptoError::InvalidState)?;
            let blob = crypto::sealed_envelope_seal(&magic, &key, &aad, &pt)?;
            out.insert("blob_hex".into(), Value::String(hex::encode(blob)));
        }
        "sealed_envelope_open" => {
            let magic = hex::decode(s("magic_hex")).map_err(|_| CryptoError::InvalidState)?;
            let key = parse_hex32(&v, "key_hex")?;
            let aad = hex::decode(s("aad_hex")).map_err(|_| CryptoError::InvalidState)?;
            let blob = hex::decode(s("blob_hex")).map_err(|_| CryptoError::InvalidCiphertext)?;
            let fallback = v
                .get("fallback_to_empty_aad")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let pt = crypto::sealed_envelope_open(&magic, &key, &aad, &blob, fallback)?;
            out.insert("plaintext_hex".into(), Value::String(hex::encode(pt)));
        }
        "xchacha20_seal" => {
            let key = parse_hex32(&v, "key_hex")?;
            let aad = hex::decode(s("aad_hex")).map_err(|_| CryptoError::InvalidState)?;
            let pt = hex::decode(s("plaintext_hex")).map_err(|_| CryptoError::InvalidState)?;
            let blob = crypto::xchacha20poly1305_seal(&key, &aad, &pt)?;
            out.insert("blob_hex".into(), Value::String(hex::encode(blob)));
        }
        "xchacha20_open" => {
            let key = parse_hex32(&v, "key_hex")?;
            let aad = hex::decode(s("aad_hex")).map_err(|_| CryptoError::InvalidState)?;
            let blob = hex::decode(s("blob_hex")).map_err(|_| CryptoError::InvalidCiphertext)?;
            let pt = crypto::xchacha20poly1305_open(&key, &aad, &blob)?;
            out.insert("plaintext_hex".into(), Value::String(hex::encode(pt)));
        }
        "blossom_cache_filename" => {
            let name = nostr::blossom_decrypted_cache_filename(
                s("sha256_hex"),
                s("url_or_path"),
                s("key_hex"),
                v.get("extension").and_then(Value::as_str),
            );
            out.insert("filename".into(), Value::String(name));
        }
        "parse_extended_command" => match proto::parse_extended_slash_command(s("raw")) {
            None => {
                out.insert("kind".into(), Value::String("none".into()));
            }
            Some(proto::ExtendedSlashCommand::Ping { target }) => {
                out.insert("kind".into(), Value::String("ping".into()));
                out.insert("target".into(), target.map_or(Value::Null, Value::String));
            }
            Some(proto::ExtendedSlashCommand::Trace { target }) => {
                out.insert("kind".into(), Value::String("trace".into()));
                out.insert("target".into(), target.map_or(Value::Null, Value::String));
            }
            Some(proto::ExtendedSlashCommand::Help) => {
                out.insert("kind".into(), Value::String("help".into()));
            }
            Some(proto::ExtendedSlashCommand::Pay(mode)) => {
                out.insert("kind".into(), Value::String("pay".into()));
                match mode {
                    proto::PayCommandMode::Empty => {
                        out.insert("pay_mode".into(), Value::String("empty".into()));
                    }
                    proto::PayCommandMode::PocketWallet {
                        amount_sats,
                        memo,
                        public_confirmed,
                    } => {
                        out.insert("pay_mode".into(), Value::String("pocket_wallet".into()));
                        out.insert("amount_sats".into(), Value::from(amount_sats));
                        out.insert("memo".into(), memo.map_or(Value::Null, Value::String));
                        out.insert("public_confirmed".into(), Value::Bool(public_confirmed));
                    }
                    proto::PayCommandMode::CashuToken {
                        raw_token,
                        public_confirmed,
                    } => {
                        out.insert("pay_mode".into(), Value::String("cashu_token".into()));
                        out.insert("raw_token".into(), Value::String(raw_token));
                        out.insert("public_confirmed".into(), Value::Bool(public_confirmed));
                    }
                }
            }
            Some(proto::ExtendedSlashCommand::Standard(_)) => {
                out.insert("kind".into(), Value::String("standard".into()));
            }
        },
        "extract_lightning_tokens" => {
            let toks = proto::extract_lightning_tokens(s("text"));
            let arr: Vec<Value> = toks
                .into_iter()
                .map(|t| {
                    let mut m = Map::new();
                    m.insert(
                        "kind".into(),
                        Value::String(
                            match t.kind {
                                proto::LightningTokenKind::LightningUri => "lightning_uri",
                                proto::LightningTokenKind::Bolt11 => "bolt11",
                                proto::LightningTokenKind::Lnurl => "lnurl",
                            }
                            .into(),
                        ),
                    );
                    m.insert("raw".into(), Value::String(t.raw));
                    m.insert("normalized_uri".into(), Value::String(t.normalized_uri));
                    m.insert("start_utf16".into(), Value::from(t.start_utf16));
                    m.insert("end_utf16".into(), Value::from(t.end_utf16));
                    Value::Object(m)
                })
                .collect();
            out.insert("tokens".into(), Value::Array(arr));
        }
        "normalize_lightning_uri" => {
            out.insert(
                "uri".into(),
                proto::normalize_lightning_uri(s("raw")).map_or(Value::Null, Value::String),
            );
        }
        "parse_action_emote" => {
            let is_private = v
                .get("is_private")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match proto::parse_action_emote(s("content"), is_private) {
                Some(em) => {
                    out.insert("matched".into(), Value::Bool(true));
                    out.insert(
                        "kind".into(),
                        Value::String(
                            match em.kind {
                                proto::ActionEmoteKind::Hug => "hug",
                                proto::ActionEmoteKind::Slap => "slap",
                                proto::ActionEmoteKind::Wave => "wave",
                            }
                            .into(),
                        ),
                    );
                    out.insert("actor".into(), Value::String(em.actor));
                    out.insert("target".into(), Value::String(em.target));
                    out.insert(
                        "is_android_interop".into(),
                        Value::Bool(em.is_android_interop),
                    );
                }
                None => {
                    out.insert("matched".into(), Value::Bool(false));
                }
            }
        }
        "is_valid_action_name" => {
            let max_chars = match v.get("max_chars") {
                None | Some(Value::Null) => 32usize,
                Some(val) => val
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or(CryptoError::InvalidState)?,
            };
            out.insert(
                "valid".into(),
                Value::Bool(proto::is_valid_action_name_token(s("token"), max_chars)),
            );
        }
        "plan_silent_block" => {
            let plan = proto::plan_silent_cross_identity_block(
                s("fingerprint"),
                s("nickname"),
                v.get("noise_public_key_hex").and_then(Value::as_str),
                &parse_str_list(&v, "associated_nostr_pubkeys"),
            );
            out.insert(
                "persist_fingerprint".into(),
                Value::String(plan.persist_fingerprint),
            );
            out.insert(
                "persist_nickname".into(),
                Value::String(plan.persist_nickname),
            );
            out.insert(
                "block_nostr_pubkeys".into(),
                Value::Array(
                    plan.block_nostr_pubkeys
                        .into_iter()
                        .map(Value::String)
                        .collect(),
                ),
            );
            out.insert(
                "send_unfavorited_notification".into(),
                Value::Bool(plan.send_unfavorited_notification),
            );
        }
        "safe_unblock_nostr" => {
            let safe = proto::nostr_pubkeys_safe_to_unblock(
                &parse_str_list(&v, "candidates"),
                &parse_str_list(&v, "still_blocked"),
            );
            out.insert(
                "safe_pubkeys".into(),
                Value::Array(safe.into_iter().map(Value::String).collect()),
            );
        }
        _ => return Err(CryptoError::InvalidState),
    }

    serde_json::to_string(&Value::Object(out)).map_err(|_| CryptoError::InvalidState)
}

// ---------------------------------------------------------------------------
// 2. Stateful Courier Store-and-Forward & One-Time Prekeys Coordinator
// ---------------------------------------------------------------------------

#[derive(Default)]
struct CourierPrekeyInner {
    courier: proto::CourierStore,
    bridge: proto::BridgeCourierEngine,
    local_prekeys: proto::LocalPrekeyStore,
    remote_prekeys: proto::PrekeyBundleStore,
    pending_prekeys: proto::PendingPrekeyBundleQueue,
}

#[derive(uniffi::Object)]
pub struct CourierPrekeyCoordinator {
    inner: Mutex<CourierPrekeyInner>,
}

#[uniffi::export]
impl CourierPrekeyCoordinator {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(CourierPrekeyInner::default()),
        }
    }

    pub fn command_json(&self, op: String, input_json: String) -> Result<String, CryptoError> {
        let v: Value = serde_json::from_str(&input_json).map_err(|_| CryptoError::InvalidState)?;
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let now_ms = v.get("now_ms").and_then(Value::as_u64).unwrap_or(0);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Map::new();

        match op.as_str() {
            "courier_deposit" => {
                let env = parse_courier_envelope(&v)?;
                let dep = parse_hex32(&v, "depositor_key_hex")?;
                let tier = if s("tier") == "favorite" {
                    proto::CourierDepositorTier::Favorite
                } else {
                    proto::CourierDepositorTier::Verified
                };
                let res = g.courier.deposit(env, dep, tier, now_ms);
                let label = match res {
                    proto::CourierDepositOutcome::Accepted => "accepted",
                    proto::CourierDepositOutcome::DuplicateUpdated => "duplicate_updated",
                    proto::CourierDepositOutcome::RejectedInvalid => "rejected_invalid",
                    proto::CourierDepositOutcome::RejectedExpired => "rejected_expired",
                    proto::CourierDepositOutcome::RejectedExpiryTooFar => "rejected_expiry_too_far",
                    proto::CourierDepositOutcome::RejectedDepositorQuota => {
                        "rejected_depositor_quota"
                    }
                    proto::CourierDepositOutcome::RejectedStoreFull => "rejected_store_full",
                };
                out.insert("outcome".into(), Value::String(label.into()));
                out.insert("len".into(), Value::from(g.courier.len() as u64));
            }
            "courier_plan_direct_handover" => {
                let tags = parse_tag_list(&v, "candidate_tags_hex");
                let link_key = parse_opt_hex32(&v, "recipient_link_key_hex")?;
                let items = g.courier.plan_direct_handover(&tags, link_key, now_ms);
                let arr: Vec<Value> = items
                    .iter()
                    .map(|it| {
                        let mut m = Map::new();
                        m.insert(
                            "ciphertext_hash_hex".into(),
                            Value::String(hex::encode(it.ciphertext_hash)),
                        );
                        m.insert("envelope".into(), encode_courier_envelope_val(&it.envelope));
                        Value::Object(m)
                    })
                    .collect();
                out.insert("items".into(), Value::Array(arr));
            }
            "courier_commit_direct_handover" => {
                let hash = parse_hex32(&v, "ciphertext_hash_hex")?;
                let link_key = parse_opt_hex32(&v, "recipient_link_key_hex")?;
                let retain = v
                    .get("retain_prekey_copy")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let ok = g
                    .courier
                    .commit_direct_handover(&hash, link_key, retain, now_ms);
                out.insert("committed".into(), Value::Bool(ok));
                out.insert("len".into(), Value::from(g.courier.len() as u64));
            }
            "courier_plan_spray" => {
                let peer = parse_hex32(&v, "peer_key_hex")?;
                let tags = parse_tag_list(&v, "peer_candidate_tags_hex");
                let offers = g.courier.plan_spray_copies(peer, &tags, now_ms);
                let arr: Vec<Value> = offers
                    .iter()
                    .map(|o| {
                        let mut m = Map::new();
                        m.insert(
                            "ciphertext_hash_hex".into(),
                            Value::String(hex::encode(o.ciphertext_hash)),
                        );
                        m.insert("offered_copies".into(), Value::from(o.offered_copies));
                        m.insert("envelope".into(), encode_courier_envelope_val(&o.envelope));
                        Value::Object(m)
                    })
                    .collect();
                out.insert("offers".into(), Value::Array(arr));
            }
            "courier_commit_spray" => {
                let hash = parse_hex32(&v, "ciphertext_hash_hex")?;
                let peer = parse_hex32(&v, "peer_key_hex")?;
                let sent = v
                    .get("sent_copies")
                    .and_then(Value::as_u64)
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or(CryptoError::InvalidState)?;
                out.insert(
                    "committed".into(),
                    Value::Bool(g.courier.commit_spray_copy(&hash, peer, sent)),
                );
            }
            "bridge_enqueue_drop" => {
                let env = parse_courier_envelope(&v)?;
                let rec = parse_hex32(&v, "recipient_static_key_hex")?;
                let res =
                    g.bridge
                        .enqueue_outbound_drop(s("message_id").to_owned(), &rec, &env, now_ms);
                let label = match res {
                    proto::BridgeDropQueueOutcome::Enqueued => "enqueued",
                    proto::BridgeDropQueueOutcome::AlreadyPublished => "already_published",
                    proto::BridgeDropQueueOutcome::AlreadyPendingOrActive => {
                        "already_pending_or_active"
                    }
                    proto::BridgeDropQueueOutcome::PreviouslyRejected => "previously_rejected",
                    proto::BridgeDropQueueOutcome::RejectedOversized => "rejected_oversized",
                    proto::BridgeDropQueueOutcome::RejectedExpired => "rejected_expired",
                };
                out.insert("outcome".into(), Value::String(label.into()));
                out.insert(
                    "pending".into(),
                    Value::from(g.bridge.pending_count() as u64),
                );
            }
            // Claims the next queued drop to publish. Hand the returned object back unchanged to
            // `bridge_finish_drop` with the result.
            "bridge_begin_next_drop" => {
                let next = g.bridge.begin_next_drop_operation(now_ms);
                out.insert(
                    "drop".into(),
                    next.map_or(Value::Null, |(token, drop)| {
                        let mut m = Map::new();
                        // A string: tokens may exceed what JSON readers hold exactly.
                        m.insert("token".into(), Value::String(token.to_string()));
                        m.insert("dedup_key".into(), Value::String(drop.dedup_key));
                        m.insert("message_id".into(), Value::String(drop.message_id));
                        m.insert(
                            "recipient_tag_hex".into(),
                            Value::String(drop.recipient_tag_hex),
                        );
                        m.insert(
                            "envelope_hex".into(),
                            Value::String(hex::encode(drop.envelope_bytes)),
                        );
                        m.insert("expiry_ms".into(), Value::from(drop.expiry_ms));
                        m.insert("queued_at_ms".into(), Value::from(drop.queued_at_ms));
                        Value::Object(m)
                    }),
                );
            }
            // `result`: "published", "rejected" by the relay, "retry" (held until
            // `bridge_release_held_drops`) or "abandoned".
            "bridge_finish_drop" => {
                let d = v.get("drop").ok_or(CryptoError::InvalidState)?;
                let text = |k: &str| {
                    d.get(k)
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .ok_or(CryptoError::InvalidState)
                };
                let number = |k: &str| {
                    d.get(k)
                        .and_then(Value::as_u64)
                        .ok_or(CryptoError::InvalidState)
                };
                let token: u64 = text("token")?
                    .parse()
                    .map_err(|_| CryptoError::InvalidState)?;
                let drop = proto::PendingBridgeDrop {
                    dedup_key: text("dedup_key")?,
                    message_id: text("message_id")?,
                    recipient_tag_hex: text("recipient_tag_hex")?,
                    envelope_bytes: hex::decode(text("envelope_hex")?)
                        .map_err(|_| CryptoError::InvalidState)?,
                    expiry_ms: number("expiry_ms")?,
                    queued_at_ms: number("queued_at_ms")?,
                };
                let result = s("result");
                if !matches!(result, "published" | "rejected" | "retry" | "abandoned") {
                    return Err(CryptoError::InvalidState);
                }
                let finished = g.bridge.finish_drop_operation(
                    drop,
                    token,
                    result == "published",
                    result == "rejected",
                    result == "retry",
                    now_ms,
                );
                out.insert("finished".into(), Value::Bool(finished));
            }
            "bridge_release_held_drops" => {
                let released = g.bridge.release_held_operations(now_ms);
                out.insert("released".into(), Value::from(released as u64));
            }
            "bridge_preflight_inbound" => {
                let tags: Vec<Vec<String>> = v
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|row| {
                                row.as_array().map(|r| {
                                    r.iter()
                                        .filter_map(|c| c.as_str().map(str::to_owned))
                                        .collect()
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let cand = parse_tag_list(&v, "local_candidate_tags_hex");
                let kind = v
                    .get("kind")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(CryptoError::InvalidState)?;
                match g.bridge.preflight_inbound_drop_event(
                    s("event_id"),
                    kind,
                    &tags,
                    s("content_b64"),
                    &cand,
                    now_ms,
                ) {
                    proto::BridgeDropInboundPreflight::Accepted { event_id, envelope } => {
                        out.insert("status".into(), Value::String("accepted".into()));
                        out.insert("event_id".into(), Value::String(event_id));
                        out.insert("envelope".into(), encode_courier_envelope_val(&envelope));
                    }
                    other => {
                        let label = match other {
                            proto::BridgeDropInboundPreflight::Accepted { .. } => "accepted",
                            proto::BridgeDropInboundPreflight::IgnoredWrongKind => {
                                "ignored_wrong_kind"
                            }
                            proto::BridgeDropInboundPreflight::IgnoredDuplicate => {
                                "ignored_duplicate"
                            }
                            proto::BridgeDropInboundPreflight::IgnoredNoMatchingTag => {
                                "ignored_no_matching_tag"
                            }
                            proto::BridgeDropInboundPreflight::RejectedMalformed => {
                                "rejected_malformed"
                            }
                            proto::BridgeDropInboundPreflight::RejectedOversized => {
                                "rejected_oversized"
                            }
                            proto::BridgeDropInboundPreflight::RejectedExpired => {
                                "rejected_expired"
                            }
                        };
                        out.insert("status".into(), Value::String(label.into()));
                    }
                }
            }
            "bridge_mark_consumed" => {
                g.bridge
                    .mark_drop_event_consumed(s("event_id").to_owned(), now_ms);
                out.insert("ok".into(), Value::Bool(true));
            }
            "local_prekey_replenish" => {
                let replenished = g.local_prekeys.replenish_if_needed(now_ms, || {
                    let kp = crypto::X25519Keypair::generate().ok()?;
                    Some((*kp.private_key_bytes(), *kp.public_key_bytes()))
                });
                out.insert("replenished".into(), Value::Bool(replenished));
                out.insert(
                    "unconsumed".into(),
                    Value::from(g.local_prekeys.unconsumed_count() as u64),
                );
                out.insert(
                    "generated_at_ms".into(),
                    Value::from(g.local_prekeys.generated_at_ms()),
                );
            }
            "local_prekey_sign_bundle" => {
                let static_pub = parse_hex32(&v, "noise_static_public_key_hex")?;
                let seed = parse_hex32(&v, "ed25519_seed_hex")?;
                let prekeys = g.local_prekeys.current_bundle_prekeys();
                let bundle = crypto::sign_prekey_bundle(
                    static_pub,
                    prekeys,
                    g.local_prekeys.generated_at_ms(),
                    &seed,
                )?;
                let wire_bytes = bundle.encode().map_err(|_| CryptoError::InvalidState)?;
                out.insert("bundle_hex".into(), Value::String(hex::encode(wire_bytes)));
                out.insert(
                    "prekey_count".into(),
                    Value::from(bundle.prekeys.len() as u64),
                );
            }
            "local_prekey_mark_consumed" => {
                let id = v
                    .get("id")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(CryptoError::InvalidState)?;
                out.insert(
                    "consumed".into(),
                    Value::Bool(g.local_prekeys.mark_consumed(id, now_ms)),
                );
                out.insert(
                    "generated_at_ms".into(),
                    Value::from(g.local_prekeys.generated_at_ms()),
                );
            }
            "local_prekey_private_key_for" => {
                let id = v
                    .get("id")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(CryptoError::InvalidState)?;
                out.insert(
                    "private_key_hex".into(),
                    g.local_prekeys
                        .private_key_for(id, now_ms)
                        .map_or(Value::Null, |k| Value::String(hex::encode(k))),
                );
            }
            "remote_prekey_store_verified" => {
                let raw = hex::decode(s("bundle_hex")).map_err(|_| CryptoError::InvalidState)?;
                let bundle =
                    wire::PrekeyBundle::decode(&raw).map_err(|_| CryptoError::InvalidState)?;
                let sign_pk = parse_hex32(&v, "signing_public_key_hex")?;
                if !crypto::verify_prekey_bundle(&bundle, &sign_pk) {
                    return Err(CryptoError::InvalidSignature);
                }
                let res = g
                    .remote_prekeys
                    .store_verified_bundle(bundle, sign_pk, now_ms);
                out.insert("outcome".into(), prekey_outcome_label(res));
            }
            // The owner's signing key was just authenticated over Noise: drop a cached bundle
            // signed by any other key, then store the newest pending bundle that verifies.
            "remote_prekey_owner_authenticated" => {
                let owner = parse_hex32(&v, "noise_static_public_key_hex")?;
                let sign_pk = parse_hex32(&v, "signing_public_key_hex")?;
                let invalidated = g
                    .remote_prekeys
                    .invalidate_unless_signed_by(&owner, &sign_pk);
                let verified = g
                    .pending_prekeys
                    .take_for_owner(&owner)
                    .into_iter()
                    .find(|b| crypto::verify_prekey_bundle(b, &sign_pk));
                let outcome = verified.map_or(Value::Null, |b| {
                    prekey_outcome_label(g.remote_prekeys.store_verified_bundle(b, sign_pk, now_ms))
                });
                out.insert("invalidated".into(), Value::Bool(invalidated));
                out.insert("outcome".into(), outcome);
            }
            "local_prekey_export" => {
                let raw = g
                    .local_prekeys
                    .export_snapshot_json()
                    .map_err(|_| CryptoError::InvalidState)?;
                let json = String::from_utf8(raw).map_err(|_| CryptoError::InvalidState)?;
                out.insert("snapshot_json".into(), Value::String(json));
            }
            "local_prekey_import" => {
                g.local_prekeys = proto::LocalPrekeyStore::import_snapshot_json(
                    s("snapshot_json").as_bytes(),
                    |private_key| {
                        crypto::X25519Keypair::from_private_key(private_key)
                            .ok()
                            .map(|kp| *kp.public_key_bytes())
                    },
                )
                .map_err(|_| CryptoError::InvalidState)?;
                out.insert(
                    "unconsumed".into(),
                    Value::from(g.local_prekeys.unconsumed_count() as u64),
                );
            }
            "remote_prekey_assign" => {
                let rec = parse_hex32(&v, "recipient_noise_key_hex")?;
                match g
                    .remote_prekeys
                    .assign_prekey(s("message_id"), &rec, now_ms)
                {
                    Some(pk) => {
                        out.insert("id".into(), Value::from(pk.id));
                        out.insert(
                            "public_key_hex".into(),
                            Value::String(hex::encode(pk.public_key)),
                        );
                    }
                    None => {
                        out.insert("id".into(), Value::Null);
                    }
                }
            }
            "remote_prekey_pending_push" => {
                let raw = hex::decode(s("bundle_hex")).map_err(|_| CryptoError::InvalidState)?;
                let bundle =
                    wire::PrekeyBundle::decode(&raw).map_err(|_| CryptoError::InvalidState)?;
                out.insert(
                    "queued".into(),
                    Value::Bool(g.pending_prekeys.push(bundle, now_ms)),
                );
            }
            "wipe_all" => {
                g.courier.clear();
                g.bridge.wipe();
                g.local_prekeys.wipe();
                g.remote_prekeys.clear();
                g.pending_prekeys.clear();
                out.insert("ok".into(), Value::Bool(true));
            }
            _ => return Err(CryptoError::InvalidState),
        }

        serde_json::to_string(&Value::Object(out)).map_err(|_| CryptoError::InvalidState)
    }
}

fn prekey_outcome_label(outcome: proto::PrekeyBundleStoreOutcome) -> Value {
    let label = match outcome {
        proto::PrekeyBundleStoreOutcome::Stored => "stored",
        proto::PrekeyBundleStoreOutcome::IgnoredStale => "ignored_stale",
        proto::PrekeyBundleStoreOutcome::RejectedInvalid => "rejected_invalid",
        proto::PrekeyBundleStoreOutcome::RejectedFutureSkew => "rejected_future_skew",
        proto::PrekeyBundleStoreOutcome::RejectedExpired => "rejected_expired",
    };
    Value::String(label.into())
}

impl Default for CourierPrekeyCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// 3. Stateful BLE Transport Policy Engine
// ---------------------------------------------------------------------------

#[derive(Default)]
struct BlePolicyInner {
    stream: wire::NotificationStreamAssembler,
    ping: proto::BleMeshPingTracker,
    transfers: proto::BleOutboundFragmentTransferScheduler,
    relays: proto::BleScheduledRelayStore,
    route_cache: proto::BleSourceRouteFailureCache,
    noise_queues: proto::BleNoiseSessionQueues,
    media_receipts: proto::BlePrivateMediaReceiptStore,
    conn_scheduler: proto::BleConnectionScheduler,
}

#[derive(uniffi::Object)]
pub struct BleTransportPolicyEngine {
    inner: Mutex<BlePolicyInner>,
}

#[uniffi::export]
impl BleTransportPolicyEngine {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(BlePolicyInner::default()),
        }
    }

    pub fn command_json(&self, op: String, input_json: String) -> Result<String, CryptoError> {
        let v: Value = serde_json::from_str(&input_json).map_err(|_| CryptoError::InvalidState)?;
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let now_ms = v.get("now_ms").and_then(Value::as_u64).unwrap_or(0);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Map::new();

        match op.as_str() {
            "stream_append_chunk" => {
                let chunk = hex::decode(s("chunk_hex")).map_err(|_| CryptoError::InvalidState)?;
                let frames = g.stream.append_chunk(&chunk, now_ms);
                out.insert(
                    "frames_hex".into(),
                    Value::Array(
                        frames
                            .into_iter()
                            .map(|f| Value::String(hex::encode(f)))
                            .collect(),
                    ),
                );
                out.insert(
                    "buffered_len".into(),
                    Value::from(g.stream.buffered_len() as u64),
                );
            }
            "stream_reset" => {
                g.stream.reset();
                out.insert("ok".into(), Value::Bool(true));
            }
            "ping_record_probe" => {
                let nonce = parse_hex8(&v, "nonce_hex")?;
                g.ping.record_probe(nonce, s("peer_id").to_owned(), now_ms);
                out.insert("ok".into(), Value::Bool(true));
            }
            "ping_match_pong" => {
                let nonce = parse_hex8(&v, "nonce_hex")?;
                out.insert(
                    "rtt_ms".into(),
                    g.ping
                        .match_pong(nonce, s("peer_id"), now_ms)
                        .map_or(Value::Null, Value::from),
                );
            }
            "ping_allow_inbound" => {
                let link = if s("link_role") == "central" {
                    proto::BleIngressLinkId::Central(s("link_id").to_owned())
                } else {
                    proto::BleIngressLinkId::Peripheral(s("link_id").to_owned())
                };
                out.insert(
                    "allowed".into(),
                    Value::Bool(g.ping.allow_inbound_ping(&link, now_ms)),
                );
            }
            "fanout_select" => {
                let mut links = Vec::new();
                if let Some(arr) = v.get("links").and_then(Value::as_array) {
                    for item in arr {
                        links.push(proto::BleLinkTarget {
                            link_id: item
                                .get("link_id")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned(),
                            peer_id: item
                                .get("peer_id")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            is_peripheral: item
                                .get("is_peripheral")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                            is_writable: item
                                .get("is_writable")
                                .and_then(Value::as_bool)
                                .unwrap_or(true),
                        });
                    }
                }
                let selected = proto::select_ble_fanout_targets(
                    &links,
                    parse_msg_type(&v, "msg_type")?,
                    s("message_id"),
                    v.get("recipient_peer_id").and_then(Value::as_str),
                    v.get("exclude_link_id").and_then(Value::as_str),
                    v.get("preferred_peripheral_link").and_then(Value::as_str),
                );
                out.insert(
                    "targets".into(),
                    Value::Array(selected.into_iter().map(Value::String).collect()),
                );
            }
            "transfer_submit" => {
                let audience = match s("audience_kind") {
                    "direct_peer" => {
                        proto::BleTransferAudience::DirectPeer(s("audience_id").to_owned())
                    }
                    "direct_link" => {
                        proto::BleTransferAudience::DirectLink(s("audience_id").to_owned())
                    }
                    _ => proto::BleTransferAudience::Broadcast,
                };
                let outcome = g.transfers.submit(proto::BleOutboundTransferJob {
                    job_id: v.get("job_id").and_then(Value::as_u64).unwrap_or(0),
                    content_key: s("content_key").to_owned(),
                    transfer_id: v
                        .get("transfer_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    audience,
                });
                let label = match outcome {
                    proto::BleTransferSubmitOutcome::StartNow => "start_now",
                    proto::BleTransferSubmitOutcome::Queued => "queued",
                    proto::BleTransferSubmitOutcome::Deduplicated => "deduplicated",
                    proto::BleTransferSubmitOutcome::RejectedDirectLinkBusy => {
                        "rejected_direct_link_busy"
                    }
                };
                out.insert("outcome".into(), Value::String(label.into()));
            }
            "transfer_finish" => {
                let started = g
                    .transfers
                    .finish(v.get("job_id").and_then(Value::as_u64).unwrap_or(0));
                out.insert(
                    "started_job_ids".into(),
                    Value::Array(started.into_iter().map(|j| Value::from(j.job_id)).collect()),
                );
            }
            "relay_schedule" => {
                let prio = match s("priority") {
                    "high" => proto::BleRelayPriority::High,
                    "low" => proto::BleRelayPriority::Low,
                    _ => proto::BleRelayPriority::Normal,
                };
                let payload = match v.get("payload_hex") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(Value::String(raw_hex)) => {
                        hex::decode(raw_hex).map_err(|_| CryptoError::InvalidState)?
                    }
                    Some(_) => return Err(CryptoError::InvalidState),
                };
                let ok = g.relays.schedule(
                    s("id").to_owned(),
                    prio,
                    v.get("due_at_ms").and_then(Value::as_u64).unwrap_or(now_ms),
                    payload,
                );
                out.insert("scheduled".into(), Value::Bool(ok));
                out.insert("len".into(), Value::from(g.relays.len() as u64));
            }
            "relay_drain_due" => {
                let due = g.relays.drain_due(now_ms);
                let ids: Vec<Value> = due.iter().map(|d| Value::String(d.id.clone())).collect();
                let items: Vec<Value> = due
                    .into_iter()
                    .map(|d| {
                        let mut m = Map::new();
                        m.insert("id".into(), Value::String(d.id));
                        m.insert("due_at_ms".into(), Value::from(d.due_at_ms));
                        m.insert(
                            "payload_hex".into(),
                            Value::String(hex::encode(d.payload_bytes)),
                        );
                        Value::Object(m)
                    })
                    .collect();
                out.insert("ids".into(), Value::Array(ids));
                out.insert("items".into(), Value::Array(items));
            }
            "route_note_send" => {
                g.route_cache.note_routed_send(s("peer_id"), now_ms);
                out.insert("ok".into(), Value::Bool(true));
            }
            "route_note_inbound" => {
                g.route_cache.note_inbound_activity(s("peer_id"), now_ms);
                out.insert("ok".into(), Value::Bool(true));
            }
            "route_is_suppressed" => {
                out.insert(
                    "suppressed".into(),
                    Value::Bool(g.route_cache.is_suppressed(s("peer_id"), now_ms)),
                );
            }
            "media_receipt_record" => {
                out.insert(
                    "recorded".into(),
                    Value::Bool(g.media_receipts.record_accepted(
                        s("message_id").to_owned(),
                        s("relative_path").to_owned(),
                        now_ms,
                    )),
                );
            }
            "media_receipt_lookup" => {
                let st = g.media_receipts.lookup(s("message_id"));
                let label = match st {
                    proto::MediaReceiptLookup::Unknown => "unknown",
                    proto::MediaReceiptLookup::Accepted => "accepted",
                    proto::MediaReceiptLookup::Tombstoned => "tombstoned",
                    proto::MediaReceiptLookup::Quarantined => "quarantined",
                    proto::MediaReceiptLookup::Unavailable => "unavailable",
                };
                out.insert("status".into(), Value::String(label.into()));
            }
            "media_receipt_mark_deleted" => {
                out.insert(
                    "deleted".into(),
                    Value::Bool(g.media_receipts.mark_deleted(
                        s("message_id").to_owned(),
                        parse_str_list(&v, "paths"),
                        now_ms,
                    )),
                );
            }
            "conn_observe" => {
                let rssi = match v.get("rssi") {
                    None | Some(Value::Null) => -80i32,
                    Some(val) => val
                        .as_i64()
                        .and_then(|n| i32::try_from(n).ok())
                        .ok_or(CryptoError::InvalidState)?,
                };
                g.conn_scheduler
                    .observe_candidate(proto::BleConnectCandidate {
                        peripheral_id: s("peripheral_id").to_owned(),
                        rssi,
                        connectable: v
                            .get("connectable")
                            .and_then(Value::as_bool)
                            .unwrap_or(true),
                        last_seen_ms: now_ms,
                    });
                out.insert(
                    "candidate_count".into(),
                    Value::from(g.conn_scheduler.candidate_count() as u64),
                );
            }
            "conn_pick_next" => {
                let active_central_count = match v.get("active_central_count") {
                    None | Some(Value::Null) => 0usize,
                    Some(val) => val
                        .as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or(CryptoError::InvalidState)?,
                };
                let active_fringe_count = match v.get("active_fringe_count") {
                    None | Some(Value::Null) => 0usize,
                    Some(val) => val
                        .as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or(CryptoError::InvalidState)?,
                };
                let picked = g.conn_scheduler.pick_next_to_connect(
                    active_central_count,
                    active_fringe_count,
                    v.get("isolated_for_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    now_ms,
                );
                out.insert(
                    "peripheral_id".into(),
                    picked.map_or(Value::Null, |c| Value::String(c.peripheral_id)),
                );
            }
            "noise_queue_clear" => {
                g.noise_queues.clear();
                out.insert("ok".into(), Value::Bool(true));
            }
            _ => return Err(CryptoError::InvalidState),
        }

        serde_json::to_string(&Value::Object(out)).map_err(|_| CryptoError::InvalidState)
    }
}

impl Default for BleTransportPolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// 4. Stateful Utilities Store (Custom Relays, SharedKeyCache, Scoped Gate, Geohash Trackers)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct UtilitiesStateInner {
    custom_relays: nostr::CustomRelaySettings,
    shared_key_cache: nostr::SharedKeyCache,
    frame_queue: nostr::BoundedRelayFrameQueue,
    inbound_gate: nostr::SubscriptionScopedInboundGate,
    delivery_attempts: proto::PrivateDeliveryAttemptTracker,
    geo_participants: proto::GeohashParticipantTracker,
    geo_activity: proto::GeohashChatActivityTracker,
}

#[derive(uniffi::Object)]
pub struct UtilitiesStateStore {
    inner: Mutex<UtilitiesStateInner>,
}

#[uniffi::export]
impl UtilitiesStateStore {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(UtilitiesStateInner::default()),
        }
    }

    pub fn command_json(&self, op: String, input_json: String) -> Result<String, CryptoError> {
        let v: Value = serde_json::from_str(&input_json).map_err(|_| CryptoError::InvalidState)?;
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let now_ms = v.get("now_ms").and_then(Value::as_u64).unwrap_or(0);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Map::new();

        match op.as_str() {
            "custom_relay_add" => match g.custom_relays.add_relay(s("url")) {
                Ok(norm) => {
                    out.insert("ok".into(), Value::Bool(true));
                    out.insert("url".into(), Value::String(norm));
                }
                Err(e) => {
                    out.insert("ok".into(), Value::Bool(false));
                    let label = match e {
                        nostr::AddCustomRelayError::Malformed => "malformed",
                        nostr::AddCustomRelayError::AlreadyPresent => "already_present",
                        nostr::AddCustomRelayError::LimitReached => "limit_reached",
                    };
                    out.insert("error".into(), Value::String(label.into()));
                }
            },
            "custom_relay_set_publish_dm" => {
                g.custom_relays.set_publish_custom_relays_in_dm_list(
                    v.get("enabled").and_then(Value::as_bool).unwrap_or(false),
                );
                out.insert(
                    "dm_relays".into(),
                    Value::Array(
                        g.custom_relays
                            .effective_dm_relays()
                            .into_iter()
                            .map(Value::String)
                            .collect(),
                    ),
                );
            }
            "shared_key_get_or_derive" => {
                let priv_b =
                    hex::decode(s("private_key_hex")).map_err(|_| CryptoError::InvalidKeyLength)?;
                let pub_b =
                    hex::decode(s("peer_pubkey_hex")).map_err(|_| CryptoError::InvalidKeyLength)?;
                let key = g
                    .shared_key_cache
                    .get_or_derive(&priv_b, &pub_b)
                    .map_err(|_| CryptoError::CryptographicFailure)?;
                out.insert(
                    "conversation_key_hex".into(),
                    Value::String(hex::encode(key)),
                );
                out.insert(
                    "generation".into(),
                    Value::from(g.shared_key_cache.generation()),
                );
            }
            "shared_key_clear" => {
                g.shared_key_cache.clear();
                out.insert(
                    "generation".into(),
                    Value::from(g.shared_key_cache.generation()),
                );
            }
            "frame_queue_enqueue" => {
                let ok = g.frame_queue.enqueue(s("frame").to_owned());
                out.insert("enqueued".into(), Value::Bool(ok));
                out.insert("len".into(), Value::from(g.frame_queue.len() as u64));
            }
            "frame_queue_next_batch" => {
                let max = match v.get("max_count") {
                    None | Some(Value::Null) => 16usize,
                    Some(val) => val
                        .as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or(CryptoError::InvalidState)?,
                };
                let batch = g.frame_queue.next_batch(max);
                out.insert(
                    "frames".into(),
                    Value::Array(batch.into_iter().map(Value::String).collect()),
                );
            }
            "inbound_gate_register" => {
                let gen = g.inbound_gate.register_subscription(
                    s("subscription_id").to_owned(),
                    s("context_key").to_owned(),
                    parse_str_list(&v, "relay_urls"),
                );
                out.insert("generation".into(), Value::from(gen));
            }
            "inbound_gate_remove" => {
                g.inbound_gate.remove_subscription(s("subscription_id"));
                out.insert("ok".into(), Value::Bool(true));
            }
            "geo_participant_record" => {
                g.geo_participants
                    .record_activity(s("geohash"), s("pubkey_hex"), now_ms);
                out.insert(
                    "active_count".into(),
                    Value::from(g.geo_participants.active_count(s("geohash"), now_ms) as u64),
                );
            }
            "geo_activity_record" => {
                g.geo_activity
                    .record_chat(s("geohash"), s("author_pubkey"), now_ms);
                out.insert(
                    "active_authors".into(),
                    Value::from(g.geo_activity.active_authors(s("geohash"), now_ms) as u64),
                );
            }
            "geo_activity_most_active" => {
                let best = g
                    .geo_activity
                    .most_active_geohash(&parse_str_list(&v, "candidates"), now_ms);
                out.insert("geohash".into(), best.map_or(Value::Null, Value::String));
            }
            "delivery_attempt_count" => {
                out.insert(
                    "count".into(),
                    Value::from(g.delivery_attempts.active_count() as u64),
                );
            }
            "panic_reset" => {
                g.custom_relays.reset_for_panic();
                g.shared_key_cache.clear();
                g.frame_queue.clear();
                g.inbound_gate.reset_all();
                g.geo_participants.clear();
                g.geo_activity.clear();
                out.insert("ok".into(), Value::Bool(true));
            }
            _ => return Err(CryptoError::InvalidState),
        }

        serde_json::to_string(&Value::Object(out)).map_err(|_| CryptoError::InvalidState)
    }
}

impl Default for UtilitiesStateStore {
    fn default() -> Self {
        Self::new()
    }
}
