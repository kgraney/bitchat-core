//! Blossom (BUD-01 / BUD-02 / BUD-11) protocol helpers: kind-24242 upload/delete
//! authorization events and headers (ephemeral or explicit signer), default server
//! pools, custom-server resolution, bounded upload response validation, and a
//! Sans-I/O per-`(host, content_type)` failure-cooldown & sticky-server state machine.

use std::collections::HashMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use url::Url;
use zeroize::Zeroize;

use crate::error::NostrError;
use crate::event::NostrEvent;
use crate::keys::{decode_hex_32, derive_xonly_public_key_hex, generate_keypair};
use crate::relays::validate_remote_https_url_with_options;

/// Public Blossom servers known to accept `application/octet-stream` (same order on iOS & Android).
pub const DEFAULT_BLOSSOM_SERVERS: [&str; 4] = [
    "https://nostr.download",
    "https://blossom.ditto.pub",
    "https://blossom.yakihonne.com",
    "https://blossom.data.haus",
];

/// Public Blossom servers for public media images (`image/jpeg`, e.g. Place Feed).
pub const DEFAULT_PUBLIC_MEDIA_BLOSSOM_SERVERS: [&str; 4] = [
    "https://blossom.primal.net",
    "https://nostr.download",
    "https://blossom.ditto.pub",
    "https://blossom.yakihonne.com",
];

/// BUD-01 / BUD-02 Nostr event kind for Blossom authorization headers.
pub const BLOSSOM_AUTH_KIND: u32 = 24_242;
/// Default validity duration of a Blossom upload/delete authorization (5 minutes).
pub const BLOSSOM_AUTH_LIFETIME_SECS: i64 = 5 * 60;
/// Maximum accepted JSON response body size from a Blossom `/upload` endpoint (64 KiB).
pub const BLOSSOM_MAX_UPLOAD_RESPONSE_BYTES: usize = 64 * 1024;
/// Per-`(host, content_type)` failure cooldown duration (5 minutes).
pub const BLOSSOM_HOST_FAILURE_COOLDOWN_SECS: i64 = 5 * 60;
/// Maximum validated HTTP redirect hops permitted during Blossom downloads.
pub const BLOSSOM_MAX_DOWNLOAD_REDIRECTS: u32 = 3;

/// Blossom BUD-02 authorization verb.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlossomAuthAction {
    Upload,
    Delete,
}

impl BlossomAuthAction {
    pub const fn tag_value(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Delete => "delete",
        }
    }

    pub const fn default_content(self) -> &'static str {
        match self {
            Self::Upload => "Upload blob",
            Self::Delete => "Delete blob",
        }
    }
}

/// Built-in Blossom server pool selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlossomMediaPool {
    /// Encrypted opaque blobs (`application/octet-stream`).
    EncryptedBlob,
    /// Public Place Feed media (`image/jpeg`).
    PublicMedia,
}

/// Resolved upload server targets and whether the caller configured a custom override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlossomUploadTargets {
    pub servers: Vec<String>,
    pub is_custom_server: bool,
}

pub fn default_blossom_servers() -> Vec<String> {
    DEFAULT_BLOSSOM_SERVERS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

pub fn default_public_media_blossom_servers() -> Vec<String> {
    DEFAULT_PUBLIC_MEDIA_BLOSSOM_SERVERS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

pub fn blossom_servers_for_pool(pool: BlossomMediaPool) -> Vec<String> {
    match pool {
        BlossomMediaPool::EncryptedBlob => default_blossom_servers(),
        BlossomMediaPool::PublicMedia => default_public_media_blossom_servers(),
    }
}

/// Resolves Blossom upload targets for `pool`, honoring an optional user-configured custom server.
///
/// - `None` or blank `custom_server_url`: returns the built-in default `pool` (`is_custom_server = false`).
/// - Non-empty `custom_server_url`: validates strictly via `validate_remote_https_url_with_options`
///   and fails closed (`Err(NostrError::InvalidEvent)`) instead of falling back to third-party servers.
pub fn resolve_blossom_upload_targets(
    custom_server_url: Option<&str>,
    pool: BlossomMediaPool,
    allow_onion: bool,
) -> Result<BlossomUploadTargets, NostrError> {
    if let Some(raw) = custom_server_url {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let mut validated = validate_remote_https_url_with_options(trimmed, allow_onion)
                .ok_or(NostrError::InvalidEvent("invalid Blossom server URL"))?;
            let parsed = url::Url::parse(&validated)
                .map_err(|_| NostrError::InvalidEvent("invalid Blossom server URL"))?;
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(NostrError::InvalidEvent(
                    "Blossom server URL must not contain query or fragment",
                ));
            }
            while validated.ends_with('/') {
                validated.pop();
            }
            return Ok(BlossomUploadTargets {
                servers: vec![validated],
                is_custom_server: true,
            });
        }
    }
    Ok(BlossomUploadTargets {
        servers: blossom_servers_for_pool(pool),
        is_custom_server: false,
    })
}

fn normalize_blossom_sha256_hex(raw: &str) -> Result<String, NostrError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(NostrError::InvalidEvent(
            "Blossom sha256 must be 64 hex characters",
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Creates a signed BUD-02 / BUD-11 `kind 24242` Blossom authorization event for `action`
/// (`t=upload` or `t=delete`), using either an explicit signer private key (hex) or a
/// single-use ephemeral keypair when `signer_private_key_hex` is `None`.
pub fn create_blossom_auth_event(
    action: BlossomAuthAction,
    sha256_hex: &str,
    now_unix_secs: i64,
    expiration_unix_secs: i64,
    signer_private_key_hex: Option<&str>,
) -> Result<NostrEvent, NostrError> {
    let sha_lower = normalize_blossom_sha256_hex(sha256_hex)?;
    let (pubkey_hex, mut priv_bytes) = match signer_private_key_hex {
        Some(priv_hex) => {
            let trimmed = priv_hex.trim();
            let priv_arr = decode_hex_32(trimmed, NostrError::InvalidPrivateKey)?;
            let pub_hex = derive_xonly_public_key_hex(trimmed)?;
            (pub_hex, priv_arr)
        }
        None => {
            let mut kp = generate_keypair()?;
            let priv_arr = decode_hex_32(&kp.private_key_hex, NostrError::InvalidPrivateKey)?;
            kp.private_key_hex.zeroize();
            (kp.public_key_hex.clone(), priv_arr)
        }
    };

    let signed = NostrEvent::new(
        pubkey_hex,
        now_unix_secs,
        BLOSSOM_AUTH_KIND,
        vec![
            vec!["t".to_string(), action.tag_value().to_string()],
            vec!["x".to_string(), sha_lower],
            vec!["expiration".to_string(), expiration_unix_secs.to_string()],
        ],
        action.default_content(),
    )
    .sign(&priv_bytes);
    priv_bytes.zeroize();
    signed
}

/// Builds a `"Nostr <base64>"` BUD-02 / BUD-11 `Authorization` header for `Upload` or `Delete`.
///
/// - When `expiration_unix_secs` is `None`, defaults to `now_unix_secs + BLOSSOM_AUTH_LIFETIME_SECS`.
/// - When `signer_private_key_hex` is `None`, signs with a fresh single-use ephemeral keypair.
pub fn build_blossom_auth_header(
    action: BlossomAuthAction,
    sha256_hex: &str,
    now_unix_secs: i64,
    expiration_unix_secs: Option<i64>,
    signer_private_key_hex: Option<&str>,
) -> Result<String, NostrError> {
    let expiration = expiration_unix_secs
        .unwrap_or_else(|| now_unix_secs.saturating_add(BLOSSOM_AUTH_LIFETIME_SECS));
    let signed = create_blossom_auth_event(
        action,
        sha256_hex,
        now_unix_secs,
        expiration,
        signer_private_key_hex,
    )?;
    let json = signed.to_json()?;
    Ok(format!("Nostr {}", STANDARD.encode(json.as_bytes())))
}

/// Builds a fresh `"Nostr <base64>"` BUD-02 upload `Authorization` header signed with a
/// single-use ephemeral keypair so Blossom servers cannot learn the user's Nostr identity
/// or correlate two uploads.
pub fn build_blossom_upload_auth_header(
    sha256_hex: &str,
    now_unix_secs: i64,
) -> Result<String, NostrError> {
    build_blossom_auth_header(
        BlossomAuthAction::Upload,
        sha256_hex,
        now_unix_secs,
        None,
        None,
    )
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

/// Sans-I/O Blossom server selection & failure-cooldown state machine.
///
/// Tracks per-`(host, content_type)` failure cooldowns (`cooldown_secs`, default 300 s),
/// sticky last-working server per `content_type`, and backward wall-clock jump recovery.
/// Cooldowns and sticky selection apply only to default multi-server pools (`!is_custom_server`).
#[derive(Debug, Clone)]
pub struct BlossomServerPool {
    cooldown_secs: i64,
    cooldowns: HashMap<(String, String), i64>,
    last_working: HashMap<String, String>,
    last_observed_secs: Option<i64>,
}

impl Default for BlossomServerPool {
    fn default() -> Self {
        Self::new(BLOSSOM_HOST_FAILURE_COOLDOWN_SECS)
    }
}

impl BlossomServerPool {
    pub fn new(cooldown_secs: i64) -> Self {
        Self {
            cooldown_secs: cooldown_secs.max(1),
            cooldowns: HashMap::new(),
            last_working: HashMap::new(),
            last_observed_secs: None,
        }
    }

    fn observe_clock(&mut self, now_secs: i64) {
        if let Some(prev) = self.last_observed_secs {
            if now_secs < prev {
                self.cooldowns.clear();
            }
        }
        self.last_observed_secs = Some(now_secs);
    }

    fn server_host_key(base_url: &str) -> String {
        if let Ok(parsed) = Url::parse(base_url.trim()) {
            if let Some(host) = parsed.host_str() {
                let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
                if let Some(port) = parsed.port() {
                    return format!("{host_lower}:{port}");
                }
                return host_lower;
            }
        }
        base_url.trim().trim_end_matches('/').to_ascii_lowercase()
    }

    fn normalize_content_type(content_type: &str) -> String {
        content_type.trim().to_ascii_lowercase()
    }

    /// Returns `true` iff `(host(base_url), content_type)` is actively cooled down at `now_secs`.
    pub fn is_cooled_down(&mut self, base_url: &str, content_type: &str, now_secs: i64) -> bool {
        self.observe_clock(now_secs);
        let key = (
            Self::server_host_key(base_url),
            Self::normalize_content_type(content_type),
        );
        let Some(&until) = self.cooldowns.get(&key) else {
            return false;
        };
        let remaining = until.saturating_sub(now_secs);
        if remaining <= 0 || remaining > self.cooldown_secs {
            self.cooldowns.remove(&key);
            return false;
        }
        true
    }

    /// Orders candidate upload servers for `(content_type, now_secs)`:
    /// - Custom server or `<= 1` candidate: returned verbatim.
    /// - Default pool: optionally promotes `last_working[content_type]` to the front
    ///   when `prefer_last_working == true`, then partitions into
    ///   `[non-cooled-down in order] ++ [cooled-down in order]` so healthy servers are
    ///   tried first while still falling back if every server is cooled down.
    pub fn ordered_candidates(
        &mut self,
        base_urls: &[String],
        content_type: &str,
        is_custom_server: bool,
        prefer_last_working: bool,
        now_secs: i64,
    ) -> Vec<String> {
        self.observe_clock(now_secs);
        if is_custom_server || base_urls.len() <= 1 {
            return base_urls.to_vec();
        }
        let ct = Self::normalize_content_type(content_type);
        let mut ordered: Vec<String> = Vec::with_capacity(base_urls.len());
        if prefer_last_working {
            if let Some(sticky) = self.last_working.get(&ct) {
                if let Some(found) = base_urls.iter().find(|u| *u == sticky) {
                    ordered.push(found.clone());
                }
            }
        }
        for url in base_urls {
            if !ordered.iter().any(|existing| existing == url) {
                ordered.push(url.clone());
            }
        }

        let mut healthy = Vec::with_capacity(ordered.len());
        let mut cooled = Vec::new();
        for url in ordered {
            if self.is_cooled_down(&url, &ct, now_secs) {
                cooled.push(url);
            } else {
                healthy.push(url);
            }
        }
        healthy.extend(cooled);
        healthy
    }

    /// Records a successful upload to `base_url` for `content_type`.
    /// Clears any active cooldown and updates sticky `last_working` when `!is_custom_server`.
    pub fn record_success(&mut self, base_url: &str, content_type: &str, is_custom_server: bool) {
        if is_custom_server {
            return;
        }
        let ct = Self::normalize_content_type(content_type);
        self.cooldowns
            .remove(&(Self::server_host_key(base_url), ct.clone()));
        self.last_working.insert(ct, base_url.to_string());
    }

    /// Records a server-side/transport failure for `base_url` and `content_type`.
    /// Callers must NOT call this on user cancellation or disabled-network errors.
    pub fn record_failure(
        &mut self,
        base_url: &str,
        content_type: &str,
        is_custom_server: bool,
        now_secs: i64,
    ) {
        if is_custom_server {
            return;
        }
        self.observe_clock(now_secs);
        let key = (
            Self::server_host_key(base_url),
            Self::normalize_content_type(content_type),
        );
        self.cooldowns
            .insert(key, now_secs.saturating_add(self.cooldown_secs));
    }

    /// Returns the sticky last-working server URL for `content_type`, if recorded.
    pub fn last_working_server(&self, content_type: &str) -> Option<String> {
        self.last_working
            .get(&Self::normalize_content_type(content_type))
            .cloned()
    }

    /// Clears all cooldowns, sticky servers, and clock state (e.g., on panic wipe).
    pub fn reset_for_panic(&mut self) {
        self.cooldowns.clear();
        self.last_working.clear();
        self.last_observed_secs = None;
    }
}

/// Computes the key-bound Blossom decrypted cache key `lower_hex(SHA256("<h>|<p>|<k>"))` so
/// two different decryption keys for the same ciphertext hash/path NEVER alias in local cache
/// (matches iOS `BlossomClient` v2 cache keying).
pub fn blossom_decrypted_cache_key(sha256_hex: &str, url_or_path: &str, key_hex: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(sha256_hex.trim().to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(url_or_path.trim().as_bytes());
    h.update(b"|");
    h.update(key_hex.trim().to_ascii_lowercase().as_bytes());
    hex::encode(h.finalize())
}

/// Builds the key-bound Blossom decrypted cache filename `"v2-<cache_key>.<safe_ext>"`,
/// sanitizing `extension` to lowercase ASCII alphanumeric (`1..=8` chars, fallback `"bin"`).
pub fn blossom_decrypted_cache_filename(
    sha256_hex: &str,
    url_or_path: &str,
    key_hex: &str,
    extension: Option<&str>,
) -> String {
    let key = blossom_decrypted_cache_key(sha256_hex, url_or_path, key_hex);
    let safe_ext = extension
        .map(|raw| {
            let trimmed = raw.trim().trim_start_matches('.');
            let clean: String = trimmed
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(8)
                .map(|c| c.to_ascii_lowercase())
                .collect();
            clean
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "bin".to_string());
    format!("v2-{key}.{safe_ext}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blossom_auth_header_produces_valid_ephemeral_and_explicit_upload_or_delete_events() {
        let sha_upper = "AB".repeat(32);
        let sha_lower = "ab".repeat(32);

        // Ephemeral upload normalizes sha256 to lowercase and uses fresh pubkeys.
        let h1 = build_blossom_upload_auth_header(&sha_upper, 1_700_000_000).unwrap();
        let h2 = build_blossom_upload_auth_header(&sha_lower, 1_700_000_000).unwrap();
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
        assert!(e1.tags.contains(&vec!["x".into(), sha_lower.clone()]));
        assert!(e1
            .tags
            .contains(&vec!["expiration".into(), "1700000300".into()]));

        // Invalid sha256 rejected.
        assert!(build_blossom_upload_auth_header("not-hex", 1_700_000_000).is_err());
        assert!(build_blossom_upload_auth_header(&"ab".repeat(31), 1_700_000_000).is_err());

        // Explicit signer with t=delete and custom expiration.
        let kp = generate_keypair().unwrap();
        let del_hdr = build_blossom_auth_header(
            BlossomAuthAction::Delete,
            &sha_upper,
            1_700_000_000,
            Some(1_700_000_600),
            Some(&kp.private_key_hex),
        )
        .unwrap();
        let del_json = String::from_utf8(STANDARD.decode(&del_hdr[6..]).unwrap()).unwrap();
        let del_ev = NostrEvent::from_json(&del_json).unwrap();
        assert!(del_ev.verify_signature());
        assert_eq!(del_ev.pubkey, kp.public_key_hex);
        assert_eq!(del_ev.content, "Delete blob");
        assert!(del_ev.tags.contains(&vec!["t".into(), "delete".into()]));
        assert!(del_ev.tags.contains(&vec!["x".into(), sha_lower]));
        assert!(del_ev
            .tags
            .contains(&vec!["expiration".into(), "1700000600".into()]));
    }

    #[test]
    fn blossom_targets_custom_override_and_allow_onion() {
        let enc =
            resolve_blossom_upload_targets(None, BlossomMediaPool::EncryptedBlob, false).unwrap();
        assert!(!enc.is_custom_server);
        assert_eq!(enc.servers, default_blossom_servers());

        let pub_pool =
            resolve_blossom_upload_targets(Some("   "), BlossomMediaPool::PublicMedia, false)
                .unwrap();
        assert!(!pub_pool.is_custom_server);
        assert_eq!(pub_pool.servers, default_public_media_blossom_servers());
        assert_eq!(pub_pool.servers[0], "https://blossom.primal.net");

        // Invalid custom server fails closed (never falls back to default pool).
        assert!(resolve_blossom_upload_targets(
            Some("http://blossom.example.com"),
            BlossomMediaPool::EncryptedBlob,
            false
        )
        .is_err());
        assert!(resolve_blossom_upload_targets(
            Some("https://127.0.0.1"),
            BlossomMediaPool::EncryptedBlob,
            true
        )
        .is_err());

        // .onion requires allow_onion = true and still enforces https://.
        assert!(resolve_blossom_upload_targets(
            Some("https://myblossom.onion/"),
            BlossomMediaPool::EncryptedBlob,
            false
        )
        .is_err());
        let onion = resolve_blossom_upload_targets(
            Some("HTTPS://myblossom.onion/"),
            BlossomMediaPool::EncryptedBlob,
            true,
        )
        .unwrap();
        assert!(onion.is_custom_server);
        assert_eq!(onion.servers, vec!["https://myblossom.onion"]);
    }

    #[test]
    fn blossom_server_pool_cooldown_isolation_sticky_and_clock_jump() {
        let mut pool = BlossomServerPool::default();
        let servers = default_blossom_servers();
        let octet = "application/octet-stream";
        let jpeg = "image/jpeg";

        // Failure cools down server[0] for octet-stream only, not jpeg.
        pool.record_failure(&servers[0], octet, false, 1_000);
        assert!(pool.is_cooled_down(&servers[0], octet, 1_100));
        assert!(!pool.is_cooled_down(&servers[0], jpeg, 1_100));

        let ordered = pool.ordered_candidates(&servers, octet, false, true, 1_100);
        assert_eq!(ordered[0], servers[1]);
        assert_eq!(ordered.last().unwrap(), &servers[0]);

        // Recording success on server[1] makes it sticky when prefer_last_working == true.
        pool.record_success(&servers[1], octet, false);
        assert_eq!(
            pool.last_working_server(octet).as_deref(),
            Some(servers[1].as_str())
        );
        // After cooldown expires (1_300), server[1] still comes first when sticky is enabled.
        let after_expiry = pool.ordered_candidates(&servers, octet, false, true, 1_301);
        assert_eq!(after_expiry[0], servers[1]);
        assert_eq!(after_expiry[1], servers[0]);
        // Without sticky preference, original pool order is restored once cooldown expires.
        let non_sticky = pool.ordered_candidates(&servers, octet, false, false, 1_301);
        assert_eq!(non_sticky, servers);

        // Backward wall-clock jump resets active cooldowns immediately.
        pool.record_failure(&servers[2], octet, false, 2_000);
        assert!(pool.is_cooled_down(&servers[2], octet, 2_010));
        assert!(!pool.is_cooled_down(&servers[2], octet, 1_500));

        // Custom server never records cooldowns or sticky state.
        pool.record_failure("https://custom.example", octet, true, 3_000);
        assert!(!pool.is_cooled_down("https://custom.example", octet, 3_010));

        // Panic reset clears everything.
        pool.reset_for_panic();
        assert!(pool.last_working_server(octet).is_none());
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
