use std::sync::Mutex;

use bitchat_crypto as crypto;
use bitchat_protocol as proto;
use serde_json::{Map, Value};

use crate::crypto::CryptoError;

fn map_backup_err(err: crypto::IdentityBackupError) -> CryptoError {
    match err {
        crypto::IdentityBackupError::DecryptionFailed
        | crypto::IdentityBackupError::WrongPairingCode => CryptoError::DecryptionFailed,
        crypto::IdentityBackupError::LinkExpired => CryptoError::SessionExpired,
        crypto::IdentityBackupError::PayloadTooLarge => CryptoError::MessageTooLarge,
        crypto::IdentityBackupError::CorruptedKeyMaterial => CryptoError::InvalidKeyLength,
        crypto::IdentityBackupError::PassphraseTooShort
        | crypto::IdentityBackupError::InvalidBackupFormat
        | crypto::IdentityBackupError::InvalidLinkCode => CryptoError::InvalidCiphertext,
        crypto::IdentityBackupError::RandomGenerationFailed => CryptoError::CryptographicFailure,
    }
}

/// Seals a JSON identity backup into `"bitchat-backup-v2:..."` using RFC 7914 scrypt + ChaCha20-Poly1305.
#[uniffi::export]
pub fn identity_seal_backup_v2(
    plaintext_json: Vec<u8>,
    passphrase: String,
) -> Result<String, CryptoError> {
    crypto::seal_identity_backup_v2(
        &plaintext_json,
        &passphrase,
        crypto::ScryptBackupParameters::STANDARD,
    )
    .map_err(map_backup_err)
}

/// Opens a `"bitchat-backup-v2:..."` or legacy `"bitchat-backup-v1:..."` portable backup string.
#[uniffi::export]
pub fn identity_open_backup(encoded: String, passphrase: String) -> Result<Vec<u8>, CryptoError> {
    crypto::open_identity_backup(&encoded, &passphrase)
        .map(|o| o.plaintext_json)
        .map_err(map_backup_err)
}

/// Multi-device link cryptographic operations (`op`: `"generate_secret"`, `"seal_v2"`, `"open_v2"`).
#[uniffi::export]
pub fn identity_device_link_op_json(op: String, input_json: String) -> Result<String, CryptoError> {
    let v: Value = serde_json::from_str(&input_json).map_err(|_| CryptoError::InvalidState)?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
    let mut out = Map::new();
    match op.as_str() {
        "generate_secret" => {
            let sec = crypto::generate_pairing_secret().map_err(map_backup_err)?;
            out.insert("pairing_secret".into(), Value::String(sec));
        }
        "seal_v2" => {
            let exp = v
                .get("expires_at_epoch")
                .and_then(Value::as_i64)
                .ok_or(CryptoError::InvalidState)?;
            let url = crypto::seal_device_link_v2(
                s("envelope_json").as_bytes(),
                s("pairing_secret"),
                exp,
            )
            .map_err(map_backup_err)?;
            out.insert("link_url".into(), Value::String(url));
        }
        "open_v2" => {
            let now = v
                .get("now_epoch")
                .and_then(Value::as_i64)
                .ok_or(CryptoError::InvalidState)?;
            let opened = crypto::open_device_link_v2(s("link_url"), s("pairing_secret"), now)
                .map_err(map_backup_err)?;
            let env = String::from_utf8(opened.envelope_json)
                .map_err(|_| CryptoError::InvalidCiphertext)?;
            out.insert(
                "expires_at_epoch".into(),
                Value::from(opened.expires_at_epoch),
            );
            out.insert("envelope_json".into(), Value::String(env));
        }
        _ => return Err(CryptoError::InvalidState),
    }
    Ok(Value::Object(out).to_string())
}

#[derive(Default, uniffi::Object)]
pub struct DeviceLinkingState {
    inner: Mutex<proto::DeviceLinkingState>,
}

#[uniffi::export]
impl DeviceLinkingState {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self::default()
    }

    /// Executes a device-linking state command JSON (`op`: `"record"`, `"remove"`, `"implicit"`,
    /// `"status"`, `"reset_for_panic"`).
    pub fn command_json(&self, req_json: String) -> String {
        let Ok(v) = serde_json::from_str::<Value>(&req_json) else {
            return r#"{"ok":false}"#.to_string();
        };
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let mut guard = self.inner.lock().unwrap();
        let changed = match s("op") {
            "record" => {
                let Some(linked_at_ms) = v.get("linked_at_ms").and_then(Value::as_u64) else {
                    return r#"{"ok":false}"#.to_string();
                };
                guard.record_linked_device(proto::LinkedDeviceRecord {
                    id: s("id").to_owned(),
                    name: s("name").to_owned(),
                    platform: s("platform").to_owned(),
                    linked_at_ms,
                });
                true
            }
            "remove" => guard.remove_linked_device(s("id")),
            "implicit" => {
                let Some(now_ms) = v.get("now_ms").and_then(Value::as_u64) else {
                    return r#"{"ok":false}"#.to_string();
                };
                guard.record_implicit_linked_device_if_needed(
                    s("id").to_owned(),
                    s("platform"),
                    now_ms,
                )
            }
            "status" => false,
            "reset_for_panic" => {
                guard.reset_for_panic();
                true
            }
            _ => return r#"{"ok":false}"#.to_string(),
        };
        let mut out = Map::new();
        out.insert("ok".into(), Value::Bool(true));
        out.insert("changed".into(), Value::Bool(changed));
        out.insert(
            "has_linked_devices".into(),
            Value::Bool(guard.has_linked_devices()),
        );
        out.insert(
            "implicit_relink_blocked".into(),
            Value::Bool(guard.is_implicit_relink_blocked()),
        );
        Value::Object(out).to_string()
    }
}
