//! Blossom (BUD-01 / BUD-02) protocol helpers: single-use kind-24242 upload
//! authorization header generation and bounded upload response validation.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use zeroize::Zeroize;

use crate::error::NostrError;
use crate::event::NostrEvent;
use crate::keys::generate_keypair;

/// Public Blossom servers known to accept `application/octet-stream` (same order on iOS & Android).
pub const DEFAULT_BLOSSOM_SERVERS: [&str; 4] = [
    "https://nostr.download",
    "https://blossom.ditto.pub",
    "https://blossom.yakihonne.com",
    "https://blossom.data.haus",
];

/// BUD-01 / BUD-02 Nostr event kind for Blossom authorization headers.
pub const BLOSSOM_AUTH_KIND: u32 = 24_242;
/// Default validity duration of a single-use upload authorization (5 minutes).
pub const BLOSSOM_AUTH_LIFETIME_SECS: i64 = 5 * 60;
/// Maximum accepted JSON response body size from a Blossom `/upload` endpoint (64 KiB).
pub const BLOSSOM_MAX_UPLOAD_RESPONSE_BYTES: usize = 64 * 1024;

pub fn default_blossom_servers() -> Vec<String> {
    DEFAULT_BLOSSOM_SERVERS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Builds a fresh `"Nostr <base64>"` BUD-02 upload `Authorization` header signed with a
/// single-use ephemeral keypair so Blossom servers cannot learn the user's Nostr identity
/// or correlate two uploads.
pub fn build_blossom_upload_auth_header(
    sha256_hex: &str,
    now_unix_secs: i64,
) -> Result<String, NostrError> {
    let mut kp = generate_keypair()?;
    let mut priv_bytes =
        hex::decode(&kp.private_key_hex).map_err(|_| NostrError::InvalidPrivateKey)?;
    let expiration = now_unix_secs.saturating_add(BLOSSOM_AUTH_LIFETIME_SECS);
    let event = NostrEvent::new(
        kp.public_key_hex.clone(),
        now_unix_secs,
        BLOSSOM_AUTH_KIND,
        vec![
            vec!["t".to_string(), "upload".to_string()],
            vec!["x".to_string(), sha256_hex.to_string()],
            vec!["expiration".to_string(), expiration.to_string()],
        ],
        "Upload blob",
    )
    .sign(&priv_bytes);
    priv_bytes.zeroize();
    kp.private_key_hex.zeroize();
    let signed = event?;
    let json = signed.to_json()?;
    Ok(format!("Nostr {}", STANDARD.encode(json.as_bytes())))
}

/// Parses a Blossom `/upload` JSON response body, verifying:
/// - Response does not exceed `BLOSSOM_MAX_UPLOAD_RESPONSE_BYTES` (64 KiB)
/// - Body is a valid JSON object
/// - If `"sha256"` is present, it matches `expected_sha256_hex` (case-insensitive)
/// - `"url"` is a non-empty string
///
/// Returns the raw URL string so the caller can apply its transport/SSRF validator.
pub fn parse_blossom_upload_response(
    body_bytes: &[u8],
    expected_sha256_hex: &str,
) -> Result<String, NostrError> {
    if body_bytes.len() > BLOSSOM_MAX_UPLOAD_RESPONSE_BYTES {
        return Err(NostrError::InvalidJson(
            "oversized Blossom upload response".into(),
        ));
    }
    let text = core::str::from_utf8(body_bytes).map_err(|_| NostrError::InvalidUtf8)?;
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| NostrError::InvalidJson(e.to_string()))?;
    let obj = value
        .as_object()
        .ok_or_else(|| NostrError::InvalidJson("expected JSON object".into()))?;
    if let Some(stored_hash) = obj.get("sha256").and_then(|v| v.as_str()) {
        if !stored_hash.eq_ignore_ascii_case(expected_sha256_hex) {
            return Err(NostrError::InvalidEvent("Blossom stored hash mismatch"));
        }
    }
    let url = obj
        .get("url")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or(NostrError::InvalidEvent("Blossom response missing url"))?;
    Ok(url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blossom_auth_header_produces_valid_ephemeral_signed_kind_24242() {
        let sha = "ab".repeat(32);
        let h1 = build_blossom_upload_auth_header(&sha, 1_700_000_000).unwrap();
        let h2 = build_blossom_upload_auth_header(&sha, 1_700_000_000).unwrap();
        assert!(h1.starts_with("Nostr "));
        let j1 = String::from_utf8(STANDARD.decode(&h1[6..]).unwrap()).unwrap();
        let j2 = String::from_utf8(STANDARD.decode(&h2[6..]).unwrap()).unwrap();
        let e1 = NostrEvent::from_json(&j1).unwrap();
        let e2 = NostrEvent::from_json(&j2).unwrap();
        assert!(e1.verify_signature());
        assert!(e2.verify_signature());
        assert_eq!(e1.kind, BLOSSOM_AUTH_KIND);
        assert_ne!(e1.pubkey, e2.pubkey);
        assert!(e1.tags.contains(&vec!["t".into(), "upload".into()]));
        assert!(e1.tags.contains(&vec!["x".into(), sha.clone()]));
        assert!(e1
            .tags
            .contains(&vec!["expiration".into(), "1700000300".into()]));
    }

    #[test]
    fn blossom_upload_response_validates_hash_and_size() {
        let sha = "ab".repeat(32);
        let ok = format!(
            r#"{{"url":"https://media.example.com/stored","sha256":"{}"}}"#,
            sha.to_uppercase()
        );
        assert_eq!(
            parse_blossom_upload_response(ok.as_bytes(), &sha).unwrap(),
            "https://media.example.com/stored"
        );
        let wrong_hash = format!(
            r#"{{"url":"https://media.example.com/stored","sha256":"{}"}}"#,
            "00".repeat(32)
        );
        assert!(parse_blossom_upload_response(wrong_hash.as_bytes(), &sha).is_err());
        assert!(parse_blossom_upload_response(b"{}", &sha).is_err());
        assert!(parse_blossom_upload_response(b"not json", &sha).is_err());
        let big = vec![b'x'; BLOSSOM_MAX_UPLOAD_RESPONSE_BYTES + 1];
        assert!(parse_blossom_upload_response(&big, &sha).is_err());
    }
}
