use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_segmentation::UnicodeSegmentation;

use crate::error::WireError;

// ---------------------------------------------------------------------------
// Swift-exact Unicode whitespace classification & trimming
// ---------------------------------------------------------------------------

/// Matches Swift `CharacterSet.whitespaces` (Unicode `Zs` Space_Separator + `\t`).
pub const fn is_swift_whitespace(c: char) -> bool {
    matches!(
        c,
        '\t' | ' ' | '\u{00A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

/// Matches Swift `CharacterSet.whitespacesAndNewlines` (Unicode `Zs | Zl | Zp` + ASCII control WS + NEL).
pub const fn is_swift_whitespace_or_newline(c: char) -> bool {
    is_swift_whitespace(c)
        || matches!(
            c,
            '\n' | '\u{000B}' | '\u{000C}' | '\r' | '\u{0085}' | '\u{2028}' | '\u{2029}'
        )
}

/// Matches Swift `String.trimmingCharacters(in: .whitespaces)`.
pub fn swift_trim_whitespaces(text: &str) -> &str {
    text.trim_matches(is_swift_whitespace)
}

/// Matches Swift `String.trimmingCharacters(in: .whitespacesAndNewlines)`.
pub fn swift_trim_whitespace_and_newlines(text: &str) -> &str {
    text.trim_matches(is_swift_whitespace_or_newline)
}

// ---------------------------------------------------------------------------
// MeshMessageIdentity & PrivateMediaMessageIdentity
// ---------------------------------------------------------------------------

const MESH_MESSAGE_ID_HEX_LEN: usize = 32;
const PRIVATE_MEDIA_DOMAIN: &[u8] = b"bitchat-private-media-message-v1";
const PRIVATE_MEDIA_PREFIX: &str = "media-";

/// Content-derived identity for public mesh messages, matching iOS & Android `MeshMessageIdentity`
/// byte-for-byte (`SHA-256("<sender_lower>|<timestamp_ms>|<swift_trimmed_content>")[..16]` as 32 hex chars).
pub fn mesh_message_stable_id(sender_id_hex: &str, timestamp_ms: u64, content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sender_id_hex.to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(timestamp_ms.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(swift_trim_whitespace_and_newlines(content).as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..MESH_MESSAGE_ID_HEX_LEN / 2])
}

fn is_hex_ascii(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| b.is_ascii_hexdigit())
}

fn is_lowercase_hex_ascii(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_uuid_text(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && is_hex_ascii(&b[0..8])
        && is_hex_ascii(&b[9..13])
        && is_hex_ascii(&b[14..18])
        && is_hex_ascii(&b[19..23])
        && is_hex_ascii(&b[24..36])
}

/// Returns `true` when `candidate` matches `media-<32 lowercase hex>`.
pub fn is_stable_private_media_id(candidate: &str) -> bool {
    let Some(rest) = candidate.strip_prefix(PRIVATE_MEDIA_PREFIX) else {
        return false;
    };
    rest.len() == MESH_MESSAGE_ID_HEX_LEN && is_lowercase_hex_ascii(rest.as_bytes())
}

/// The short form of a peer ID, so a full Noise key (64 hex digits) and its short ID agree.
fn stable_id_peer_field(peer_id: &str) -> String {
    match hex::decode(peer_id) {
        Ok(key) if key.len() == 32 => crate::peer::short_peer_id_hex(&key),
        _ => peer_id.to_ascii_lowercase(),
    }
}

/// Deterministic ID shared by sender & recipient for Noise-encrypted private photos and voice notes.
/// Matches iOS & Android `PrivateMediaMessageIdentity.stableID` byte-for-byte.
pub fn private_media_stable_id(
    sender_peer_id: &str,
    recipient_peer_id: &str,
    file_name: &str,
) -> Option<String> {
    if file_name.is_empty() || file_name.contains('/') {
        return None;
    }
    let (stem, extension) = match file_name.rfind('.') {
        Some(dot) if dot > 0 => (&file_name[..dot], file_name[dot + 1..].to_ascii_lowercase()),
        _ => (file_name, String::new()),
    };
    if stem.starts_with("img_") {
        if extension != "jpg" && extension != "jpeg" {
            return None;
        }
    } else if stem.starts_with("voice_") {
        if extension != "m4a" {
            return None;
        }
    } else {
        return None;
    }

    let last_token = stem.split('_').rfind(|part| !part.is_empty()).unwrap_or("");
    let has_uuid = is_uuid_text(last_token);
    let has_burst_id = stem
        .strip_prefix("voice_")
        .is_some_and(|rest| rest.len() == 16 && is_hex_ascii(rest.as_bytes()));
    if !has_uuid && !has_burst_id {
        return None;
    }

    let mut hasher = Sha256::new();
    hasher.update(PRIVATE_MEDIA_DOMAIN);
    for field in [
        stable_id_peer_field(sender_peer_id),
        stable_id_peer_field(recipient_peer_id),
        file_name.to_string(),
    ] {
        let bytes = field.as_bytes();
        hasher.update((bytes.len() as u32).to_be_bytes());
        hasher.update(bytes);
    }
    let digest = hasher.finalize();
    Some(format!(
        "{PRIVATE_MEDIA_PREFIX}{}",
        hex::encode(&digest[..MESH_MESSAGE_ID_HEX_LEN / 2])
    ))
}

// ---------------------------------------------------------------------------
// MessageReactionCodec & MessageReplyCodec (MessageInteractionCodec)
// ---------------------------------------------------------------------------

pub const REACTION_SENT_TARGET_LEN: usize = 8;
pub const REACTION_MAX_TARGET_GRAPHEMES: usize = 16;
pub const REACTION_MAX_EMOJI_GRAPHEMES: usize = 4;
pub const REPLY_MAX_SNIPPET_GRAPHEMES: usize = 80;

const REACTION_PREFIX: &str = "[react:";
const REACTION_SUFFIX: &str = "]";
const REPLY_PREFIX: &str = "> @";
const REPLY_SEPARATOR: &str = ": ";
const REPLY_ELLIPSIS: &str = "…";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedReaction {
    pub target_short_id: String,
    pub emoji: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedReply {
    pub quoted_sender: String,
    pub quoted_snippet: String,
    pub body: String,
}

/// Encodes `[react:<first 8 chars of target_id>:<trimmed emoji>]`.
pub fn encode_reaction(emoji: &str, target_id: &str) -> String {
    let prefix: String = target_id.chars().take(REACTION_SENT_TARGET_LEN).collect();
    format!(
        "{REACTION_PREFIX}{prefix}:{}{REACTION_SUFFIX}",
        swift_trim_whitespace_and_newlines(emoji)
    )
}

const REACTION_MAX_TARGET_BYTES: usize = 128;
const REACTION_MAX_EMOJI_BYTES: usize = 128;

/// Parses `[react:<target>:<emoji>]` using Swift-exact whitespace trimming and UAX #29 grapheme counts.
pub fn parse_reaction(content: &str) -> Option<ParsedReaction> {
    let trimmed = swift_trim_whitespace_and_newlines(content);
    let inner = trimmed
        .strip_prefix(REACTION_PREFIX)?
        .strip_suffix(REACTION_SUFFIX)?;
    let (target, emoji) = inner.split_once(':')?;
    if target.is_empty()
        || emoji.is_empty()
        || target.len() > REACTION_MAX_TARGET_BYTES
        || emoji.len() > REACTION_MAX_EMOJI_BYTES
    {
        return None;
    }
    let target_graphemes = target.graphemes(true).count();
    let emoji_graphemes = emoji.graphemes(true).count();
    if target_graphemes > REACTION_MAX_TARGET_GRAPHEMES
        || emoji_graphemes > REACTION_MAX_EMOJI_GRAPHEMES
    {
        return None;
    }
    Some(ParsedReaction {
        target_short_id: target.to_string(),
        emoji: emoji.to_string(),
    })
}

/// Collapses line breaks to spaces and trims leading/trailing Swift whitespace & newlines.
pub fn reply_single_line(text: &str) -> String {
    let collapsed = if text.contains('\n') || text.contains('\r') {
        text.replace("\r\n", " ").replace(['\n', '\r'], " ")
    } else {
        text.to_string()
    };
    swift_trim_whitespace_and_newlines(&collapsed).to_string()
}

fn clean_reply_sender(raw: &str) -> String {
    let mut sender = raw.replace("\r\n", "").replace(['\n', '\r'], "");
    sender = swift_trim_whitespace_and_newlines(&sender).to_string();
    while sender.contains(REPLY_SEPARATOR) {
        sender = sender.replace(REPLY_SEPARATOR, " ");
    }
    while let Some(rest) = sender.strip_prefix("> ") {
        sender = swift_trim_whitespaces(rest).to_string();
    }
    swift_trim_whitespace_and_newlines(&sender).to_string()
}

fn bounded_reply_snippet(preview: &str) -> String {
    let text = reply_single_line(preview);
    let graphemes: Vec<&str> = text.graphemes(true).collect();
    if graphemes.len() <= REPLY_MAX_SNIPPET_GRAPHEMES {
        return text;
    }
    let mut out = String::new();
    for g in &graphemes[..REPLY_MAX_SNIPPET_GRAPHEMES - 1] {
        out.push_str(g);
    }
    out.push_str(REPLY_ELLIPSIS);
    out
}

/// Produces a single-line reply snippet capped at 80 grapheme clusters (with trailing `…`).
pub fn reply_snippet(preview: &str) -> String {
    bounded_reply_snippet(preview)
}

/// Encodes `> @<sender>: <snippet>\n<body>` matching iOS & Android `MessageReplyCodec.encode`.
pub fn encode_reply(sender: &str, snippet: &str, body: &str) -> String {
    let clean_sender = clean_reply_sender(sender);
    let clean_snippet = bounded_reply_snippet(snippet);
    let clean_body = swift_trim_whitespace_and_newlines(body);
    if clean_sender.is_empty() || clean_snippet.is_empty() {
        return clean_body.to_string();
    }
    format!("{REPLY_PREFIX}{clean_sender}{REPLY_SEPARATOR}{clean_snippet}\n{clean_body}")
}

/// Encodes a reply bounded to `max_utf8_bytes`, trimming the snippet until it fits or dropping the
/// quote if only the body fits (while returning the full reply unchanged if even the body exceeds the limit).
pub fn encode_reply_bounded(
    sender: &str,
    snippet: &str,
    body: &str,
    max_utf8_bytes: usize,
) -> String {
    let full = encode_reply(sender, snippet, body);
    if full.len() <= max_utf8_bytes {
        return full;
    }
    let clean_body = swift_trim_whitespace_and_newlines(body);
    if clean_body.len() > max_utf8_bytes {
        return full;
    }
    let bounded = bounded_reply_snippet(snippet);
    let without_ellipsis = bounded.strip_suffix(REPLY_ELLIPSIS).unwrap_or(&bounded);
    let graphemes: Vec<&str> = without_ellipsis.graphemes(true).collect();
    for keep in (1..graphemes.len()).rev() {
        let mut shorter = String::new();
        for g in &graphemes[..keep] {
            shorter.push_str(g);
        }
        shorter.push_str(REPLY_ELLIPSIS);
        let candidate = encode_reply(sender, &shorter, body);
        if candidate.len() <= max_utf8_bytes {
            return candidate;
        }
    }
    clean_body.to_string()
}

/// Finds the first `\n` that is NOT immediately preceded by `\r` (matching Swift grapheme cluster `\r\n`).
fn first_standalone_lf(content: &str) -> Option<usize> {
    let bytes = content.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' && (i == 0 || bytes[i - 1] != b'\r') {
            return Some(i);
        }
    }
    None
}

/// Parses `> @<sender>: <snippet>\n<body>` matching iOS & Android `MessageReplyCodec.parse`.
pub fn parse_reply(content: &str) -> Option<ParsedReply> {
    if !content.starts_with(REPLY_PREFIX) {
        return None;
    }
    let newline = first_standalone_lf(content)?;
    let header = &content[REPLY_PREFIX.len()..newline];
    let (raw_sender, raw_snippet) = header.split_once(REPLY_SEPARATOR)?;
    let sender = swift_trim_whitespaces(raw_sender);
    let snippet = swift_trim_whitespaces(raw_snippet);
    let body = swift_trim_whitespace_and_newlines(&content[newline + 1..]);
    if sender.is_empty() || snippet.is_empty() || body.is_empty() {
        return None;
    }
    Some(ParsedReply {
        quoted_sender: sender.to_string(),
        quoted_snippet: snippet.to_string(),
        body: body.to_string(),
    })
}

/// Returns the reply body when `content` is a formatted reply, or `content` unchanged.
pub fn reply_body_of(content: &str) -> String {
    parse_reply(content)
        .map(|r| r.body)
        .unwrap_or_else(|| content.to_string())
}

/// Case-insensitive snippet match ignoring any trailing `…` ellipsis.
pub fn reply_matches_snippet(snippet: &str, preview: &str, raw_body: Option<&str>) -> bool {
    let needle = snippet.strip_suffix(REPLY_ELLIPSIS).unwrap_or(snippet);
    if needle.is_empty() {
        return false;
    }
    let needle_lower = needle.to_lowercase();
    if preview.to_lowercase().contains(&needle_lower) {
        return true;
    }
    raw_body.is_some_and(|raw| reply_body_of(raw).to_lowercase().contains(&needle_lower))
}

// ---------------------------------------------------------------------------
// Encrypted Remote Media Descriptor (`[bitchat-media:v1:<base64url JSON>]`)
// ---------------------------------------------------------------------------

pub const REMOTE_MEDIA_VERSION: u32 = 1;
pub const REMOTE_MEDIA_KEY_BYTES: usize = 32;
pub const REMOTE_MEDIA_MAX_PLAINTEXT_BYTES: usize = 2 * 1024 * 1024;
pub const REMOTE_MEDIA_MAX_URL_LENGTH: usize = 1024;
pub const REMOTE_MEDIA_MARKER_PREFIX: &str = "[bitchat-media:v1:";
pub const REMOTE_MEDIA_MARKER_SUFFIX: &str = "]";
const REMOTE_MEDIA_MAX_FILE_STEM_CHARS: usize = 64;
const SAFE_MEDIA_EXTENSIONS: &[&str] = &["jpg", "jpeg", "png", "webp", "m4a", "aac", "mp3", "ogg"];

/// Media presentation category derived from MIME type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteMediaKind {
    Image,
    Audio,
    File,
}

/// Wire descriptor for an AES-256-GCM encrypted Blossom media blob (`docs/REMOTE_MEDIA_V1.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteMediaDescriptor {
    pub url: String,
    /// Base64URL-encoded (no padding) 32-byte AES-256-GCM key.
    pub key: String,
    /// Lowercase hex SHA-256 of the uploaded `nonce || ciphertext || tag` blob.
    pub cipher_sha256: String,
    /// Lowercase hex SHA-256 of the decrypted plaintext bytes.
    pub plain_sha256: String,
    pub mime_type: String,
    pub file_name: String,
    pub size_bytes: u32,
}

/// Serde wire representation with fields in exact alphabetical order (`h, k, m, n, p, s, u, v`)
/// matching iOS `JSONEncoder(.sortedKeys)` and Android `RemoteMediaReference.encode()`.
#[derive(Serialize, Deserialize)]
struct RemoteMediaWireJson {
    h: String,
    k: String,
    m: String,
    n: String,
    p: String,
    s: i64,
    u: String,
    v: i64,
}

/// Decodes a Base64URL (padded or unpadded) 32-byte symmetric key.
pub fn decode_remote_media_key(key_b64url: &str) -> Option<[u8; REMOTE_MEDIA_KEY_BYTES]> {
    if key_b64url.len() > 44 {
        return None;
    }
    let bytes = if key_b64url.contains('=') {
        URL_SAFE.decode(key_b64url).ok()?
    } else {
        URL_SAFE_NO_PAD.decode(key_b64url).ok()?
    };
    bytes.try_into().ok()
}

impl RemoteMediaDescriptor {
    pub fn decode_key(&self) -> Option<[u8; REMOTE_MEDIA_KEY_BYTES]> {
        decode_remote_media_key(&self.key)
    }

    pub fn media_kind(&self) -> RemoteMediaKind {
        let lower = self.mime_type.to_ascii_lowercase();
        if lower.starts_with("image/") {
            RemoteMediaKind::Image
        } else if lower.starts_with("audio/") {
            RemoteMediaKind::Audio
        } else {
            RemoteMediaKind::File
        }
    }

    /// Safe sanitized local filename (strips directory traversal, control chars, and leading dots;
    /// caps stem so the full UTF-8 filename stays within `MAX_MEDIA_FILENAME_BYTES`; allowlists
    /// playable/displayable extensions).
    pub fn local_file_name(&self) -> String {
        let base_name = self.file_name.rsplit(['/', '\\']).next().unwrap_or("");
        let (raw_stem, raw_ext) = match base_name.rsplit_once('.') {
            Some((s, e)) => (s, e),
            None => (base_name, ""),
        };
        let ext_lower = raw_ext.to_ascii_lowercase();
        let safe_ext = if SAFE_MEDIA_EXTENSIONS.contains(&ext_lower.as_str()) {
            ext_lower.as_str()
        } else {
            match self.media_kind() {
                RemoteMediaKind::Image => "jpg",
                RemoteMediaKind::Audio => "m4a",
                RemoteMediaKind::File => "bin",
            }
        };
        let max_stem_bytes = crate::MAX_MEDIA_FILENAME_BYTES.saturating_sub(safe_ext.len() + 1);
        let filtered: String = raw_stem
            .chars()
            .filter(|c| !c.is_control() && *c != '/' && *c != '\\')
            .collect();
        let trimmed = filtered.trim().trim_matches('.');
        let mut stem = String::new();
        for ch in trimmed.chars().take(REMOTE_MEDIA_MAX_FILE_STEM_CHARS) {
            if stem.len() + ch.len_utf8() > max_stem_bytes {
                break;
            }
            stem.push(ch);
        }
        let stem = stem.trim().trim_matches('.');
        let final_stem = if stem.is_empty() { "media" } else { stem };
        format!("{final_stem}.{safe_ext}")
    }

    /// Encodes `[bitchat-media:v1:<base64url sorted-key JSON>]` matching iOS & Android golden vectors.
    pub fn encode(&self) -> Result<String, WireError> {
        let wire = RemoteMediaWireJson {
            h: self.cipher_sha256.clone(),
            k: self.key.clone(),
            m: self.mime_type.clone(),
            n: self.file_name.clone(),
            p: self.plain_sha256.clone(),
            s: i64::from(self.size_bytes),
            u: self.url.clone(),
            v: i64::from(REMOTE_MEDIA_VERSION),
        };
        let json = serde_json::to_string(&wire)
            .map_err(|_| WireError::InvalidPayload("failed serializing remote media JSON"))?;
        let payload = URL_SAFE_NO_PAD.encode(json.as_bytes());
        Ok(format!(
            "{REMOTE_MEDIA_MARKER_PREFIX}{payload}{REMOTE_MEDIA_MARKER_SUFFIX}"
        ))
    }

    /// Parses and structurally validates a standalone `[bitchat-media:v1:<base64url JSON>]` marker.
    /// Does not make network/SSRF policy decisions on `url` (those belong to the fetch layer / `bitchat-nostr`).
    pub fn parse(content: &str) -> Option<Self> {
        const MAX_MARKER_PAYLOAD_BYTES: usize = 8_192;
        const MAX_MIME_TYPE_BYTES: usize = 128;
        const MAX_RAW_FILE_NAME_BYTES: usize = 1_024;

        let trimmed = swift_trim_whitespace_and_newlines(content);
        let payload = trimmed
            .strip_prefix(REMOTE_MEDIA_MARKER_PREFIX)?
            .strip_suffix(REMOTE_MEDIA_MARKER_SUFFIX)?;
        if payload.is_empty() || payload.len() > MAX_MARKER_PAYLOAD_BYTES {
            return None;
        }
        let json_bytes = if payload.contains('=') {
            URL_SAFE.decode(payload).ok()?
        } else {
            URL_SAFE_NO_PAD.decode(payload).ok()?
        };
        let wire: RemoteMediaWireJson = serde_json::from_slice(&json_bytes).ok()?;
        if wire.v != i64::from(REMOTE_MEDIA_VERSION) {
            return None;
        }
        if wire.u.trim().is_empty()
            || wire.u.len() > REMOTE_MEDIA_MAX_URL_LENGTH
            || wire.m.len() > MAX_MIME_TYPE_BYTES
            || wire.n.len() > MAX_RAW_FILE_NAME_BYTES
        {
            return None;
        }
        if wire.s < 1 || wire.s > REMOTE_MEDIA_MAX_PLAINTEXT_BYTES as i64 {
            return None;
        }
        let cipher_sha256 = wire.h.to_ascii_lowercase();
        let plain_sha256 = wire.p.to_ascii_lowercase();
        if cipher_sha256.len() != 64 || !is_lowercase_hex_ascii(cipher_sha256.as_bytes()) {
            return None;
        }
        if plain_sha256.len() != 64 || !is_lowercase_hex_ascii(plain_sha256.as_bytes()) {
            return None;
        }
        decode_remote_media_key(&wire.k)?;
        Some(Self {
            url: wire.u,
            key: wire.k,
            cipher_sha256,
            plain_sha256,
            mime_type: wire.m,
            file_name: wire.n,
            size_bytes: wire.s as u32,
        })
    }
}
