use std::sync::Mutex;

use bitchat_crypto as crypto;
use bitchat_protocol as proto;
use bitchat_wire as wire;
use serde_json::{Map, Value};

use crate::crypto::CryptoError;

fn map_cashu_crypto_err(err: crypto::CashuCryptoError) -> CryptoError {
    match err {
        crypto::CashuCryptoError::InvalidScalar | crypto::CashuCryptoError::InvalidPoint => {
            CryptoError::InvalidKeyLength
        }
        crypto::CashuCryptoError::InvalidDleqProof => CryptoError::InvalidSignature,
        crypto::CashuCryptoError::InvalidHex
        | crypto::CashuCryptoError::InvalidInput
        | crypto::CashuCryptoError::PointAtInfinity => CryptoError::InvalidState,
        crypto::CashuCryptoError::HashToCurveFailed
        | crypto::CashuCryptoError::RandomGenerationFailed => CryptoError::CryptographicFailure,
    }
}

/// Unified Cashu Pocket Wallet token, NUT-00 BDHKE, NUT-12 DLEQ, and NUT-02/03/07/09 mint codec
/// dispatcher (`op`: `"decode_full"`, `"encode_v4"`, `"encode_v3"`, `"blind"`, `"sign"`,
/// `"create_dleq"`, `"unblind_verified"`, `"verify_dleq"`, `"secret_y"`, `"validate_mint_url"`,
/// `"parse_keysets"`, `"parse_keys"`, `"encode_swap"`, `"parse_swap"`, `"encode_checkstate"`,
/// `"parse_checkstate"`, `"encode_restore"`, `"parse_restore"`, `"is_definitive_rejection"`).
#[uniffi::export]
pub fn cashu_wallet_op_json(op: String, input_json: String) -> Result<String, CryptoError> {
    let v: Value = serde_json::from_str(&input_json).map_err(|_| CryptoError::InvalidState)?;
    let s = |k: &str| v.get(k).and_then(Value::as_str);
    let req_s = |k: &str| s(k).ok_or(CryptoError::InvalidState);
    let mut out = Map::new();

    match op.as_str() {
        "decode_full" => {
            let tokens = wire::cashu_decode_full_tokens(req_s("raw")?)
                .map_err(|_| CryptoError::InvalidState)?;
            return serde_json::to_string(&tokens).map_err(|_| CryptoError::InvalidState);
        }
        "encode_v4" => {
            let token = v
                .get("token")
                .and_then(wire::CashuToken::from_json_value)
                .ok_or(CryptoError::InvalidState)?;
            let encoded = match v.get("max_utf8_bytes") {
                None | Some(Value::Null) => wire::cashu_encode_v4_token(&token),
                Some(val) => {
                    let limit = val
                        .as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .ok_or(CryptoError::InvalidState)?;
                    wire::cashu_encode_v4_respecting_limit(&token, limit)
                }
            }
            .map_err(|_| CryptoError::InvalidState)?;
            out.insert("token".into(), Value::String(encoded));
        }
        "encode_v3" => {
            let token = v
                .get("token")
                .and_then(wire::CashuToken::from_json_value)
                .ok_or(CryptoError::InvalidState)?;
            let encoded =
                wire::cashu_encode_v3_token(&token).map_err(|_| CryptoError::InvalidState)?;
            out.insert("token".into(), Value::String(encoded));
        }
        "blind" => {
            let amount = v
                .get("amount")
                .and_then(Value::as_u64)
                .ok_or(CryptoError::InvalidState)?;
            let draft = crypto::cashu_blind_message(
                amount,
                req_s("keyset_id")?,
                s("secret_override"),
                s("blinding_factor_hex_override"),
            )
            .map_err(map_cashu_crypto_err)?;
            out.insert("amount".into(), Value::from(draft.amount));
            out.insert("keyset_id".into(), Value::String(draft.keyset_id.clone()));
            out.insert("secret".into(), Value::String(draft.secret.clone()));
            out.insert(
                "blinding_factor_hex".into(),
                Value::String(draft.blinding_factor_hex.clone()),
            );
            out.insert(
                "blinded_message".into(),
                serde_json::to_value(&draft.blinded_message)
                    .map_err(|_| CryptoError::InvalidState)?,
            );
        }
        "sign" => {
            let c_ = crypto::cashu_sign_blinded_message(req_s("B_")?, req_s("mint_privkey_hex")?)
                .map_err(map_cashu_crypto_err)?;
            out.insert("C_".into(), Value::String(c_));
        }
        "create_dleq" => {
            let dleq = crypto::cashu_create_dleq_proof(
                req_s("B_")?,
                req_s("C_")?,
                req_s("mint_privkey_hex")?,
                s("nonce_p_hex_override"),
            )
            .map_err(map_cashu_crypto_err)?;
            return serde_json::to_string(&dleq).map_err(|_| CryptoError::InvalidState);
        }
        "unblind_verified" => {
            let dv = v.get("draft").ok_or(CryptoError::InvalidState)?;
            let draft = crypto::CashuBlindedDraft {
                amount: dv
                    .get("amount")
                    .and_then(Value::as_u64)
                    .ok_or(CryptoError::InvalidState)?,
                keyset_id: dv
                    .get("keyset_id")
                    .and_then(Value::as_str)
                    .ok_or(CryptoError::InvalidState)?
                    .to_owned(),
                secret: dv
                    .get("secret")
                    .and_then(Value::as_str)
                    .ok_or(CryptoError::InvalidState)?
                    .to_owned(),
                blinding_factor_hex: dv
                    .get("blinding_factor_hex")
                    .and_then(Value::as_str)
                    .ok_or(CryptoError::InvalidState)?
                    .to_owned(),
                blinded_message: dv
                    .get("blinded_message")
                    .and_then(wire::CashuBlindedMessage::from_json_value)
                    .ok_or(CryptoError::InvalidState)?,
            };
            let sig = v
                .get("blind_signature")
                .and_then(wire::CashuBlindSignature::from_json_value)
                .ok_or(CryptoError::InvalidState)?;
            let proof =
                crypto::cashu_unblind_verified_proof(&draft, &sig, req_s("mint_pubkey_hex")?)
                    .map_err(map_cashu_crypto_err)?;
            return serde_json::to_string(&proof).map_err(|_| CryptoError::InvalidState);
        }
        "verify_dleq" => {
            let dleq = v
                .get("dleq")
                .and_then(wire::CashuDleq::from_json_value)
                .ok_or(CryptoError::InvalidState)?;
            let valid = crypto::cashu_verify_dleq(
                req_s("secret")?,
                req_s("C")?,
                &dleq,
                req_s("mint_pubkey_hex")?,
            );
            out.insert("valid".into(), Value::Bool(valid));
        }
        "secret_y" => {
            let y =
                crypto::cashu_secret_point_y_hex(req_s("secret")?).map_err(map_cashu_crypto_err)?;
            out.insert("Y".into(), Value::String(y));
        }
        "validate_mint_url" => {
            let canonical = proto::cashu_validated_mint_base_url(
                s("url").unwrap_or(""),
                v.get("tor_enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            )
            .map_err(|_| CryptoError::InvalidState)?;
            out.insert("mint_url".into(), Value::String(canonical));
        }
        "parse_keysets" => {
            let ks = proto::cashu_parse_keysets_response(s("body").unwrap_or(""))
                .map_err(|_| CryptoError::InvalidState)?;
            return serde_json::to_string(&ks).map_err(|_| CryptoError::InvalidState);
        }
        "parse_keys" => {
            let ks = proto::cashu_parse_keys_response(
                s("body").unwrap_or(""),
                v.get("expected_input_fee_ppk")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                v.get("expected_final_expiry").and_then(Value::as_u64),
            )
            .map_err(|_| CryptoError::InvalidState)?;
            return serde_json::to_string(&ks).map_err(|_| CryptoError::InvalidState);
        }
        "encode_swap" => {
            let inputs: Vec<wire::CashuProof> = v
                .get("inputs")
                .and_then(Value::as_array)
                .ok_or(CryptoError::InvalidState)?
                .iter()
                .map(|x| wire::CashuProof::from_json_value(x).ok_or(CryptoError::InvalidState))
                .collect::<Result<Vec<_>, _>>()?;
            let outputs: Vec<wire::CashuBlindedMessage> = v
                .get("outputs")
                .and_then(Value::as_array)
                .ok_or(CryptoError::InvalidState)?
                .iter()
                .map(|x| {
                    wire::CashuBlindedMessage::from_json_value(x).ok_or(CryptoError::InvalidState)
                })
                .collect::<Result<Vec<_>, _>>()?;
            return proto::cashu_encode_swap_request_body(&inputs, &outputs)
                .map_err(|_| CryptoError::InvalidState);
        }
        "parse_swap" => {
            let sigs = proto::cashu_parse_swap_response(s("body").unwrap_or(""))
                .map_err(|_| CryptoError::InvalidState)?;
            return serde_json::to_string(&sigs).map_err(|_| CryptoError::InvalidState);
        }
        "encode_checkstate" => {
            let ys: Vec<String> = v
                .get("ys")
                .and_then(Value::as_array)
                .ok_or(CryptoError::InvalidState)?
                .iter()
                .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                .collect();
            return proto::cashu_encode_checkstate_request_body(&ys)
                .map_err(|_| CryptoError::InvalidState);
        }
        "parse_checkstate" => {
            let ys: Vec<String> = v
                .get("requested_ys")
                .and_then(Value::as_array)
                .ok_or(CryptoError::InvalidState)?
                .iter()
                .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                .collect();
            let states = proto::cashu_parse_and_normalize_checkstates(s("body").unwrap_or(""), &ys)
                .map_err(|_| CryptoError::InvalidState)?;
            return serde_json::to_string(&states).map_err(|_| CryptoError::InvalidState);
        }
        "encode_restore" => {
            let outputs: Vec<wire::CashuBlindedMessage> = v
                .get("outputs")
                .and_then(Value::as_array)
                .ok_or(CryptoError::InvalidState)?
                .iter()
                .map(|x| {
                    wire::CashuBlindedMessage::from_json_value(x).ok_or(CryptoError::InvalidState)
                })
                .collect::<Result<Vec<_>, _>>()?;
            return proto::cashu_encode_restore_request_body(&outputs)
                .map_err(|_| CryptoError::InvalidState);
        }
        "parse_restore" => {
            let (outputs, sigs) = proto::cashu_parse_restore_response(s("body").unwrap_or(""))
                .map_err(|_| CryptoError::InvalidState)?;
            out.insert(
                "outputs".into(),
                serde_json::to_value(&outputs).map_err(|_| CryptoError::InvalidState)?,
            );
            out.insert(
                "signatures".into(),
                serde_json::to_value(&sigs).map_err(|_| CryptoError::InvalidState)?,
            );
        }
        "is_definitive_rejection" => {
            let status = v
                .get("http_status")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .ok_or(CryptoError::InvalidState)?;
            out.insert(
                "definitive".into(),
                Value::Bool(proto::cashu_is_definitive_mint_rejection(
                    status,
                    s("detail"),
                )),
            );
        }
        _ => return Err(CryptoError::InvalidState),
    }
    Ok(Value::Object(out).to_string())
}

#[derive(Default, uniffi::Object)]
pub struct CashuWalletState {
    inner: Mutex<proto::CashuWalletState>,
}

#[uniffi::export]
impl CashuWalletState {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    /// Drives the Cashu Pocket Wallet state machine (`op`: `"load_snapshot"`, `"export_snapshot"`,
    /// `"trust_mint"`, `"is_mint_trusted"`, `"spendable_balance"`, `"select_mint_for_send"`,
    /// `"scrub_for_stealth"`, `"wipe"`).
    pub fn command_json(&self, req_json: String) -> String {
        let Ok(v) = serde_json::from_str::<Value>(&req_json) else {
            return r#"{"ok":false}"#.to_string();
        };
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let mut guard = self.inner.lock().unwrap();
        let mut out = Map::new();
        out.insert("ok".into(), Value::Bool(true));
        match s("op") {
            "load_snapshot" => {
                if let Ok(loaded) = proto::CashuWalletState::from_json(s("snapshot_json")) {
                    *guard = loaded;
                } else {
                    out.insert("ok".into(), Value::Bool(false));
                }
            }
            "export_snapshot" => match guard.to_json() {
                Ok(snap) => {
                    out.insert("snapshot_json".into(), Value::String(snap));
                }
                Err(_) => {
                    out.insert("ok".into(), Value::Bool(false));
                }
            },
            "trust_mint" => {
                guard.trust_mint(s("mint_url"));
            }
            "is_mint_trusted" => {
                out.insert(
                    "trusted".into(),
                    Value::Bool(guard.is_mint_trusted(s("mint_url"))),
                );
            }
            "spendable_balance" => {
                let bal =
                    guard.spendable_balance(s("unit"), v.get("mint_url").and_then(Value::as_str));
                out.insert("balance".into(), Value::from(bal));
            }
            "select_mint_for_send" => {
                let amt = v.get("amount").and_then(Value::as_u64).unwrap_or(0);
                if let Some(sel) = guard.select_mint_for_send(amt, s("unit")) {
                    out.insert("mint_url".into(), Value::String(sel.mint_url));
                    out.insert(
                        "supports_offline_exact".into(),
                        Value::Bool(sel.supports_offline_exact),
                    );
                    out.insert(
                        "selected_proof_ids".into(),
                        Value::Array(
                            sel.selected_proof_ids
                                .into_iter()
                                .map(Value::String)
                                .collect(),
                        ),
                    );
                } else {
                    out.insert("ok".into(), Value::Bool(false));
                }
            }
            "scrub_for_stealth" => {
                guard.scrub_transaction_metadata_for_stealth();
            }
            "wipe" => {
                guard.wipe();
            }
            _ => {
                out.insert("ok".into(), Value::Bool(false));
            }
        }
        Value::Object(out).to_string()
    }
}
