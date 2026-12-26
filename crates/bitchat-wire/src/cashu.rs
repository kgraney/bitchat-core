//! Bounded, display-only Cashu V3 (`cashuA`, JSON) & V4 (`cashuB`, CBOR) token decoder.
//!
//! Shared across Android (`CashuTokenDecoder.kt`) and iOS (`CashuTokenDecoder.swift`,
//! `CashuCBORReader.swift`). Tokens are bearer instruments parsed from untrusted chat
//! messages, so every path is strictly bounds-checked, depth-capped, duplicate-key-checked,
//! and panic-free.

use std::collections::{BTreeSet, HashSet};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::WireError;

/// Default maximum token length in characters, matching iOS `CashuTokenDecoder.maxTokenLength`:
/// room for `CASHU_WALLET_MAX_PROOFS_PER_TOKEN` proofs with DLEQ attachments in either version.
pub const CASHU_MAX_TOKEN_LENGTH: usize = 160_000;
/// Maximum per-proof and total amount sanity cap (`2.1 * 10^15`, order of total sats).
pub const CASHU_MAX_AMOUNT: i64 = 2_100_000_000_000_000;
/// Maximum nesting depth for both JSON (V3) and CBOR (V4).
pub const CASHU_MAX_NESTING_DEPTH: usize = 16;
/// Maximum CBOR items parsed in one V4 token.
pub const CASHU_MAX_CBOR_ITEMS: usize = 50_000;
/// Maximum array/map entries in a single CBOR container.
pub const CASHU_MAX_CBOR_CONTAINER_LEN: usize = 10_000;
/// Maximum proofs accepted in a single full wallet token decode (iOS `maxProofsPerToken = 256`).
pub const CASHU_WALLET_MAX_PROOFS_PER_TOKEN: usize = 256;
/// Stricter CBOR limits applied by the full wallet token decoder.
pub const CASHU_WALLET_MAX_CBOR_ITEMS: usize = 8_192;
pub const CASHU_WALLET_MAX_CBOR_DEPTH: usize = 12;
pub const CASHU_WALLET_MAX_CBOR_CONTAINER_LEN: usize = 2_048;
/// Maximum accepted keyset input fee in parts-per-thousand (`1_000_000` = 1000 sats/proof).
pub const CASHU_MAX_INPUT_FEE_PPK: u64 = 1_000_000;

/// NUT-12 offline DLEQ proof attached to a Cashu proof or blind signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CashuDleq {
    pub e: String,
    pub s: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r: Option<String>,
}

/// Complete Cashu bearer proof (NUT-00 / NUT-12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CashuProof {
    pub id: String,
    pub amount: u64,
    pub secret: String,
    #[serde(rename = "C")]
    pub c: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dleq: Option<CashuDleq>,
}

/// Decoded single-mint Cashu token carrying complete cryptographic proofs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CashuToken {
    pub mint_url: String,
    pub unit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    pub proofs: Vec<CashuProof>,
}

/// NUT-00 blinded output sent to a Cashu mint (`POST /v1/swap` or `/v1/restore`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CashuBlindedMessage {
    pub amount: u64,
    pub id: String,
    #[serde(rename = "B_")]
    pub b_: String,
}

/// NUT-00 / NUT-12 blind signature returned by a Cashu mint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CashuBlindSignature {
    pub amount: u64,
    pub id: String,
    #[serde(rename = "C_")]
    pub c_: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dleq: Option<CashuDleq>,
}

impl CashuDleq {
    pub fn from_json_value(v: &serde_json::Value) -> Option<Self> {
        let obj = v.as_object()?;
        let e = obj.get("e")?.as_str()?.to_string();
        let s = obj.get("s")?.as_str()?.to_string();
        let r = obj.get("r").and_then(|x| x.as_str()).map(ToOwned::to_owned);
        Some(Self { e, s, r })
    }
}

impl CashuProof {
    pub fn from_json_value(v: &serde_json::Value) -> Option<Self> {
        let obj = v.as_object()?;
        let id = obj.get("id")?.as_str()?.to_string();
        let amount = obj.get("amount")?.as_u64()?;
        let secret = obj.get("secret")?.as_str()?.to_string();
        let c = obj.get("C")?.as_str()?.to_string();
        let dleq = match obj.get("dleq") {
            None | Some(serde_json::Value::Null) => None,
            Some(dv) => Some(CashuDleq::from_json_value(dv)?),
        };
        Some(Self {
            id,
            amount,
            secret,
            c,
            dleq,
        })
    }
}

impl CashuToken {
    pub fn from_json_value(v: &serde_json::Value) -> Option<Self> {
        let obj = v.as_object()?;
        let mint_url = obj.get("mint_url")?.as_str()?.to_string();
        let unit = obj
            .get("unit")
            .and_then(|x| x.as_str())
            .unwrap_or("sat")
            .to_string();
        let memo = obj
            .get("memo")
            .and_then(|x| x.as_str())
            .map(ToOwned::to_owned);
        let proofs = obj
            .get("proofs")?
            .as_array()?
            .iter()
            .map(CashuProof::from_json_value)
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            mint_url,
            unit,
            memo,
            proofs,
        })
    }
}

impl CashuBlindedMessage {
    pub fn from_json_value(v: &serde_json::Value) -> Option<Self> {
        let obj = v.as_object()?;
        Some(Self {
            amount: obj.get("amount")?.as_u64()?,
            id: obj.get("id")?.as_str()?.to_string(),
            b_: obj.get("B_")?.as_str()?.to_string(),
        })
    }
}

impl CashuBlindSignature {
    pub fn from_json_value(v: &serde_json::Value) -> Option<Self> {
        let obj = v.as_object()?;
        let dleq = match obj.get("dleq") {
            None | Some(serde_json::Value::Null) => None,
            Some(dv) => Some(CashuDleq::from_json_value(dv)?),
        };
        Some(Self {
            amount: obj.get("amount")?.as_u64()?,
            id: obj.get("id")?.as_str()?.to_string(),
            c_: obj.get("C_")?.as_str()?.to_string(),
            dleq,
        })
    }
}

/// Decoded Cashu token summary for chat chip rendering or strict `/pay` gating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CashuTokenInfo {
    /// `"A"` (V3 JSON) or `"B"` (V4 CBOR).
    pub version: String,
    /// Sum of proof amounts (`1..=CASHU_MAX_AMOUNT`), or `None` when absent/unparsed in permissive mode.
    pub amount: Option<i64>,
    /// Sanitized currency unit (e.g. `"sat"`, `"usd"`), max 12 alphanumeric chars.
    pub unit: Option<String>,
    /// Sanitized lowercase mint host (max 48 chars).
    pub mint_host: Option<String>,
    /// Sanitized single-line memo (control chars stripped, max 80 chars).
    pub memo: Option<String>,
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes `%XX` sequences into strict UTF-8 without turning `+` into space.
fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn encode_uri_component(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for &b in value.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Strips an ASCII `prefix` case-insensitively without ever slicing inside a UTF-8 sequence.
fn strip_ascii_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        value.get(prefix.len()..)
    } else {
        None
    }
}

/// Extracts and validates the bare `cashuA...` / `cashuB...` token from raw text or a
/// `cashu:` / `cashu://` URI (optionally percent-encoded).
pub fn cashu_bare_token(raw: &str) -> Option<String> {
    cashu_bare_token_with_max_len(raw, CASHU_MAX_TOKEN_LENGTH)
}

pub fn cashu_bare_token_with_max_len(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    let has_percent = trimmed.contains('%');
    let pre_decode_cap = if has_percent {
        max_len.saturating_mul(3).saturating_add(24)
    } else {
        max_len.saturating_add(8)
    };
    if trimmed.len() > pre_decode_cap {
        return None;
    }
    let decoded;
    let token: &str = if has_percent {
        decoded = percent_decode(trimmed)?;
        decoded.as_str()
    } else {
        trimmed
    };
    // `raw` is arbitrary chat text: byte offsets 6 and 8 may fall inside a multi-byte char.
    let stripped = strip_ascii_prefix_ignore_case(token, "cashu://")
        .or_else(|| strip_ascii_prefix_ignore_case(token, "cashu:"))
        .unwrap_or(token);
    if stripped.len() < 12 || stripped.len() > max_len {
        return None;
    }
    if !stripped.starts_with("cashuA") && !stripped.starts_with("cashuB") {
        return None;
    }
    if !stripped
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'='))
    {
        return None;
    }
    Some(stripped.to_owned())
}

/// Linear-time extraction of up to `max` unique bare Cashu tokens from chat text.
/// Matches `(?i:cashu:(?://)?)?cashu[AB][A-Za-z0-9_+/%=-]{6,}` without regex backtracking.
pub fn cashu_extract_tokens(text: &str, max: usize) -> Vec<String> {
    if text.is_empty() || max == 0 {
        return Vec::new();
    }
    let bytes = text.as_bytes();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut i = 0;

    let is_payload_byte = |b: u8| -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'/' | b'%' | b'=' | b'-')
    };

    while i < bytes.len() && out.len() < max {
        // Optional case-insensitive `cashu:` or `cashu://` prefix
        let mut cursor = i;
        if cursor + 6 <= bytes.len() && bytes[cursor..cursor + 6].eq_ignore_ascii_case(b"cashu:") {
            cursor += 6;
            if cursor + 2 <= bytes.len() && &bytes[cursor..cursor + 2] == b"//" {
                cursor += 2;
            }
        }
        if cursor + 12 <= bytes.len()
            && &bytes[cursor..cursor + 5] == b"cashu"
            && matches!(bytes[cursor + 5], b'A' | b'B')
        {
            let payload_start = cursor + 6;
            let mut end = payload_start;
            while end < bytes.len() && is_payload_byte(bytes[end]) {
                end += 1;
            }
            if end - payload_start >= 6 {
                if let Some(candidate) = text.get(i..end) {
                    if let Some(bare) = cashu_bare_token(candidate) {
                        if seen.insert(bare.clone()) {
                            out.push(bare);
                        }
                    }
                }
                i = end;
                continue;
            }
        }
        // Advance to next UTF-8 char boundary
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }
    out
}

pub fn cashu_wallet_uri(token: &str) -> Option<String> {
    cashu_bare_token(token).map(|t| format!("cashu:{}", encode_uri_component(&t)))
}

pub fn cashu_web_redeem_uri(token: &str) -> Option<String> {
    cashu_bare_token(token).map(|t| {
        format!(
            "https://redeem.cashu.me/?token={}",
            encode_uri_component(&t)
        )
    })
}

/// Decodes an unpadded or canonically padded base64/base64url payload.
fn decode_base64_url(input: &str) -> Option<Vec<u8>> {
    let trimmed = input.trim_end_matches('=');
    let padding_count = input.len() - trimmed.len();
    if padding_count > 2 {
        return None;
    }
    if trimmed.len() % 4 == 1 {
        return None;
    }
    let expected_pad = (4 - (trimmed.len() % 4)) % 4;
    if padding_count != 0 && padding_count != expected_pad {
        return None;
    }
    let mut normalized = String::with_capacity(trimmed.len() + expected_pad);
    for b in trimmed.bytes() {
        match b {
            b'-' => normalized.push('+'),
            b'_' => normalized.push('/'),
            b'=' => return None, // embedded padding rejected
            _ => normalized.push(b as char),
        }
    }
    for _ in 0..expected_pad {
        normalized.push('=');
    }
    let decoded = STANDARD.decode(normalized.as_bytes()).ok()?;
    (!decoded.is_empty()).then_some(decoded)
}

/// Decodes a Cashu V3 (`cashuA`) or V4 (`cashuB`) token.
///
/// - `strict = false` (display mode): best-effort summary; an unreadable V4 CBOR payload still
///   yields a generic `CashuTokenInfo { version: "B", amount: None, ... }`.
/// - `strict = true` (`/pay` send gate): requires valid encoding, no duplicate keys, no
///   malformed entries/proofs, and a positive total amount `1..=CASHU_MAX_AMOUNT`.
pub fn cashu_decode_token(raw: &str, strict: bool) -> Option<CashuTokenInfo> {
    cashu_decode_token_with_max_len(raw, strict, CASHU_MAX_TOKEN_LENGTH)
}

pub fn cashu_decode_token_with_max_len(
    raw: &str,
    strict: bool,
    max_len: usize,
) -> Option<CashuTokenInfo> {
    let token = cashu_bare_token_with_max_len(raw, max_len)?;
    let version_byte = token.as_bytes()[5];
    let payload = decode_base64_url(&token[6..])?;
    let info = match version_byte {
        b'A' => decode_v3(&payload, strict)?,
        b'B' => match decode_v4(&payload, strict) {
            Some(parsed) => parsed,
            None if !strict => CashuTokenInfo {
                version: "B".to_string(),
                amount: None,
                unit: None,
                mint_host: None,
                memo: None,
            },
            None => return None,
        },
        _ => return None,
    };
    if strict {
        match info.amount {
            Some(a) if a > 0 => Some(info),
            _ => None,
        }
    } else {
        Some(info)
    }
}

// ---------------------------------------------------------------------------
// Sanitization Helpers
// ---------------------------------------------------------------------------

fn sanitize_host(value: Option<&str>) -> Option<String> {
    let raw = value?;
    if raw.len() > 512 {
        return None;
    }
    let after_scheme = raw.split_once("://")?.1;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    // Strip optional userinfo@
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if host_port.starts_with('[') {
        let close = host_port.find(']')?;
        &host_port[..=close]
    } else {
        host_port.split(':').next()?
    };
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    let lowered = host.to_lowercase();
    let truncated: String = lowered.chars().take(48).collect();
    (!truncated.is_empty()).then_some(truncated)
}

/// Currency unit field as declared by the token.
///
/// An invalid unit is kept distinct from an omitted one: an omitted unit defaults to `sat`, so
/// treating a malformed unit as omitted would display the amount in the wrong currency.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedUnit {
    Omitted,
    Valid(String),
    Invalid,
}

impl ParsedUnit {
    fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self::Omitted;
        }
        if trimmed.chars().count() > 12 || !trimmed.chars().all(char::is_alphanumeric) {
            return Self::Invalid;
        }
        Self::Valid(trimmed.to_owned())
    }

    fn is_invalid(&self) -> bool {
        *self == Self::Invalid
    }

    fn into_value(self) -> Option<String> {
        match self {
            Self::Valid(unit) => Some(unit),
            Self::Omitted | Self::Invalid => None,
        }
    }
}

fn sanitize_memo(value: Option<&str>) -> Option<String> {
    let raw = value?;
    if raw.chars().count() > 512 {
        return None;
    }
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed: String = cleaned.trim().chars().take(80).collect();
    (!trimmed.is_empty()).then_some(trimmed)
}

// ---------------------------------------------------------------------------
// V3 (JSON) Strict Bounded Parser
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum JsonVal {
    Object(Vec<(String, JsonVal)>),
    Array(Vec<JsonVal>),
    Str(String),
    Int(i64),
    OtherNumber,
    Null,
    Other,
}

impl JsonVal {
    fn as_object(&self) -> Option<&[(String, JsonVal)]> {
        match self {
            JsonVal::Object(pairs) => Some(pairs),
            _ => None,
        }
    }
    fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            JsonVal::Array(items) => Some(items),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s),
            _ => None,
        }
    }
    fn get(&self, key: &str) -> Option<&JsonVal> {
        // Last value wins when duplicates were permitted in permissive mode.
        self.as_object()?
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
}

struct JsonScanner<'a> {
    text: &'a str,
    bytes: &'a [u8],
    idx: usize,
    reject_duplicates: bool,
}

impl<'a> JsonScanner<'a> {
    fn new(input: &'a str, reject_duplicates: bool) -> Self {
        Self {
            text: input,
            bytes: input.as_bytes(),
            idx: 0,
            reject_duplicates,
        }
    }

    fn parse_complete(&mut self) -> Option<JsonVal> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        (self.idx == self.bytes.len()).then_some(val)
    }

    fn skip_ws(&mut self) {
        while self.idx < self.bytes.len() {
            match self.bytes[self.idx] {
                b' ' | b'\t' | b'\r' | b'\n' => self.idx += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.idx).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Option<JsonVal> {
        if depth >= CASHU_MAX_NESTING_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.expect_literal(b"true").map(|_| JsonVal::Other),
            b'f' => self.expect_literal(b"false").map(|_| JsonVal::Other),
            b'n' => self.expect_literal(b"null").map(|_| JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Option<()> {
        if self.bytes.get(self.idx..self.idx + lit.len()) == Some(lit) {
            self.idx += lit.len();
            Some(())
        } else {
            None
        }
    }

    fn parse_object(&mut self, depth: usize) -> Option<JsonVal> {
        self.idx += 1; // '{'
        self.skip_ws();
        let mut pairs = Vec::new();
        let mut seen_keys = if self.reject_duplicates {
            Some(HashSet::new())
        } else {
            None
        };
        if self.peek() == Some(b'}') {
            self.idx += 1;
            return Some(JsonVal::Object(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return None;
            }
            let key = self.parse_string()?;
            if let Some(ref mut seen) = seen_keys {
                if !seen.insert(key.clone()) {
                    return None;
                }
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return None;
            }
            self.idx += 1;
            let val = self.parse_value(depth + 1)?;
            pairs.push((key, val));
            self.skip_ws();
            match self.peek()? {
                b',' => self.idx += 1,
                b'}' => {
                    self.idx += 1;
                    return Some(JsonVal::Object(pairs));
                }
                _ => return None,
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Option<JsonVal> {
        self.idx += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.idx += 1;
            return Some(JsonVal::Array(items));
        }
        loop {
            let val = self.parse_value(depth + 1)?;
            items.push(val);
            self.skip_ws();
            match self.peek()? {
                b',' => self.idx += 1,
                b']' => {
                    self.idx += 1;
                    return Some(JsonVal::Array(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        if self.idx + 4 > self.bytes.len() {
            return None;
        }
        let mut val: u16 = 0;
        for _ in 0..4 {
            let d = hex_nibble(self.bytes[self.idx])?;
            val = (val << 4) | u16::from(d);
            self.idx += 1;
        }
        Some(val)
    }

    fn parse_string(&mut self) -> Option<String> {
        self.idx += 1; // opening '"'
        let mut out = String::new();
        while self.idx < self.bytes.len() {
            let b = self.bytes[self.idx];
            match b {
                b'"' => {
                    self.idx += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.idx += 1;
                    let esc = *self.bytes.get(self.idx)?;
                    self.idx += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let u1 = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&u1) {
                                // High surrogate must be followed by \uXXXX low surrogate
                                if self.bytes.get(self.idx..self.idx + 2) != Some(b"\\u") {
                                    return None;
                                }
                                self.idx += 2;
                                let u2 = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&u2) {
                                    return None;
                                }
                                let cp = 0x10000
                                    + ((u32::from(u1 - 0xD800) << 10) | u32::from(u2 - 0xDC00));
                                out.push(char::from_u32(cp)?);
                            } else if (0xDC00..=0xDFFF).contains(&u1) {
                                return None;
                            } else {
                                out.push(char::from_u32(u32::from(u1))?);
                            }
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1F => return None, // unescaped control char invalid in RFC 8259
                _ => {
                    // Copy the whole unescaped run at once. Every stop byte is ASCII, so both
                    // ends of the run are char boundaries.
                    let start = self.idx;
                    while self
                        .bytes
                        .get(self.idx)
                        .is_some_and(|&c| c != b'"' && c != b'\\' && c > 0x1F)
                    {
                        self.idx += 1;
                    }
                    out.push_str(self.text.get(start..self.idx)?);
                }
            }
        }
        None
    }

    fn parse_number(&mut self) -> Option<JsonVal> {
        let start = self.idx;
        if self.peek() == Some(b'-') {
            self.idx += 1;
        }
        match self.peek()? {
            b'0' => {
                self.idx += 1;
            }
            b'1'..=b'9' => {
                self.idx += 1;
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.idx += 1;
                }
            }
            _ => return None,
        }
        let mut is_pure_int = true;
        if self.peek() == Some(b'.') {
            is_pure_int = false;
            self.idx += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return None;
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.idx += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_pure_int = false;
            self.idx += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.idx += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return None;
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.idx += 1;
            }
        }
        let num_str = core::str::from_utf8(&self.bytes[start..self.idx]).ok()?;
        if is_pure_int {
            if let Ok(v) = num_str.parse::<i64>() {
                return Some(JsonVal::Int(v));
            }
        }
        Some(JsonVal::OtherNumber)
    }
}

fn decode_v3(payload: &[u8], strict: bool) -> Option<CashuTokenInfo> {
    let json_str = core::str::from_utf8(payload).ok()?;
    let root = JsonScanner::new(json_str, strict).parse_complete()?;
    let entries = root.get("token")?.as_array()?;
    if entries.is_empty() {
        return None;
    }

    let unit = match root.get("unit") {
        None | Some(JsonVal::Null) => ParsedUnit::Omitted,
        Some(JsonVal::Str(s)) => ParsedUnit::parse(s),
        Some(_) => ParsedUnit::Invalid,
    };
    if strict && unit.is_invalid() {
        return None;
    }

    let mut total: i64 = 0;
    let mut saw_amount = false;
    // A partial or double-counted sum must never be shown as the token's value.
    let mut has_malformed_proof = false;
    let mut mint_host: Option<String> = None;
    let mut seen_secrets: HashSet<(String, &str)> = HashSet::new();

    for entry in entries {
        if entry.as_object().is_none() {
            if strict {
                return None;
            }
            has_malformed_proof = true;
            continue;
        }
        let mint = entry
            .get("mint")
            .and_then(JsonVal::as_str)
            .map_or_else(String::new, canonical_mint_url);
        if mint_host.is_none() {
            mint_host = sanitize_host(entry.get("mint").and_then(JsonVal::as_str));
        }
        let proofs = match entry.get("proofs").and_then(JsonVal::as_array) {
            Some(p) if !p.is_empty() => p,
            _ => {
                if strict {
                    return None;
                }
                has_malformed_proof = true;
                continue;
            }
        };
        for proof in proofs {
            let amount_val = match proof.get("amount") {
                Some(JsonVal::Int(v)) if *v > 0 && *v <= CASHU_MAX_AMOUNT => *v,
                _ => {
                    if strict {
                        return None;
                    }
                    has_malformed_proof = true;
                    continue;
                }
            };
            if let Some(secret) = proof.get("secret").and_then(JsonVal::as_str) {
                if !secret.is_empty() && !seen_secrets.insert((mint.clone(), secret)) {
                    if strict {
                        return None;
                    }
                    has_malformed_proof = true;
                    continue;
                }
            }
            if total > CASHU_MAX_AMOUNT - amount_val {
                return None;
            }
            total += amount_val;
            saw_amount = true;
        }
    }

    Some(CashuTokenInfo {
        version: "A".to_string(),
        amount: (saw_amount && !has_malformed_proof && !unit.is_invalid()).then_some(total),
        unit: unit.into_value(),
        mint_host,
        memo: sanitize_memo(root.get("memo").and_then(JsonVal::as_str)),
    })
}

// ---------------------------------------------------------------------------
// V4 (CBOR) Bounded Reader
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) enum CborValue {
    Unsigned(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Opaque,
}

impl CborValue {
    /// Looks up a text-keyed map entry (duplicate text keys are rejected by the reader).
    fn text_key(&self, name: &str) -> Option<&CborValue> {
        let CborValue::Map(pairs) = self else {
            return None;
        };
        pairs
            .iter()
            .find(|(key, _)| matches!(key, CborValue::Text(s) if s == name))
            .map(|(_, value)| value)
    }
}

pub(crate) struct CborReader<'a> {
    bytes: &'a [u8],
    index: usize,
    item_budget: usize,
    max_depth: usize,
    max_container: usize,
    capture_bytes: bool,
}

impl<'a> CborReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            index: 0,
            item_budget: CASHU_MAX_CBOR_ITEMS,
            max_depth: CASHU_MAX_NESTING_DEPTH,
            max_container: CASHU_MAX_CBOR_CONTAINER_LEN,
            capture_bytes: false,
        }
    }

    pub(crate) fn new_wallet(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            index: 0,
            item_budget: CASHU_WALLET_MAX_CBOR_ITEMS,
            max_depth: CASHU_WALLET_MAX_CBOR_DEPTH,
            max_container: CASHU_WALLET_MAX_CBOR_CONTAINER_LEN,
            capture_bytes: true,
        }
    }

    pub(crate) fn parse_complete(&mut self) -> Option<CborValue> {
        let value = self.parse_value(0)?;
        (self.index == self.bytes.len()).then_some(value)
    }

    fn parse_value(&mut self, depth: usize) -> Option<CborValue> {
        if depth >= self.max_depth || self.item_budget == 0 {
            return None;
        }
        self.item_budget -= 1;
        let (major, argument) = self.read_head()?;
        match major {
            0 => {
                let v = i64::try_from(argument).ok()?;
                Some(CborValue::Unsigned(v))
            }
            1 => Some(CborValue::Opaque),
            2 => {
                let raw = self.read_bytes(argument)?;
                if self.capture_bytes {
                    Some(CborValue::Bytes(raw.to_vec()))
                } else {
                    Some(CborValue::Opaque)
                }
            }
            3 => {
                let raw = self.read_bytes(argument)?;
                let text = core::str::from_utf8(raw).ok()?.to_owned();
                Some(CborValue::Text(text))
            }
            4 => {
                let count = usize::try_from(argument).ok()?;
                if count > self.max_container || count > self.item_budget {
                    return None;
                }
                let mut values = Vec::with_capacity(count.min(64));
                for _ in 0..count {
                    values.push(self.parse_value(depth + 1)?);
                }
                Some(CborValue::Array(values))
            }
            5 => {
                let count = usize::try_from(argument).ok()?;
                if count > self.max_container || count > self.item_budget / 2 {
                    return None;
                }
                let mut pairs = Vec::with_capacity(count.min(64));
                let mut text_keys = BTreeSet::new();
                for _ in 0..count {
                    let key = self.parse_value(depth + 1)?;
                    let val = self.parse_value(depth + 1)?;
                    if let CborValue::Text(ref k) = key {
                        if !text_keys.insert(k.clone()) {
                            return None;
                        }
                    }
                    pairs.push((key, val));
                }
                Some(CborValue::Map(pairs))
            }
            6 => self.parse_value(depth + 1),
            7 => Some(CborValue::Opaque),
            _ => None,
        }
    }

    pub(crate) fn read_head(&mut self) -> Option<(u8, u64)> {
        let head = *self.bytes.get(self.index)?;
        self.index += 1;
        let major = head >> 5;
        let info = head & 0x1f;
        let argument = match info {
            0..=23 => u64::from(info),
            24 => self.read_uint(1)?,
            25 => self.read_uint(2)?,
            26 => self.read_uint(4)?,
            27 => self.read_uint(8)?,
            _ => return None,
        };
        Some((major, argument))
    }

    fn read_uint(&mut self, width: usize) -> Option<u64> {
        let end = self.index.checked_add(width)?;
        let slice = self.bytes.get(self.index..end)?;
        self.index = end;
        let mut value: u64 = 0;
        for &b in slice {
            value = (value << 8) | u64::from(b);
        }
        Some(value)
    }

    pub(crate) fn read_bytes(&mut self, count: u64) -> Option<&'a [u8]> {
        let n = usize::try_from(count).ok()?;
        let end = self.index.checked_add(n)?;
        let slice = self.bytes.get(self.index..end)?;
        self.index = end;
        Some(slice)
    }
}

fn decode_v4(payload: &[u8], strict: bool) -> Option<CashuTokenInfo> {
    let CborValue::Map(root_pairs) = CborReader::new(payload).parse_complete()? else {
        return None;
    };

    let mut total: i64 = 0;
    let mut saw_amount = false;
    let mut has_malformed_proof = false;
    let mut seen_secrets: HashSet<&str> = HashSet::new();
    let mut mint_host: Option<String> = None;
    let mut unit = ParsedUnit::Omitted;
    let mut memo: Option<String> = None;

    for (key, value) in &root_pairs {
        let CborValue::Text(ref key_str) = *key else {
            continue;
        };
        match key_str.as_str() {
            "m" => {
                if let CborValue::Text(ref s) = *value {
                    mint_host = sanitize_host(Some(s));
                }
            }
            "u" => {
                unit = match *value {
                    CborValue::Text(ref s) => ParsedUnit::parse(s),
                    _ => ParsedUnit::Invalid,
                };
            }
            "d" => {
                if let CborValue::Text(ref s) = *value {
                    memo = sanitize_memo(Some(s));
                }
            }
            "t" => {
                let groups = match value {
                    CborValue::Array(g) if !g.is_empty() => g,
                    _ => {
                        if strict {
                            return None;
                        }
                        has_malformed_proof = true;
                        continue;
                    }
                };
                for group in groups {
                    let CborValue::Map(ref group_pairs) = *group else {
                        if strict {
                            return None;
                        }
                        has_malformed_proof = true;
                        continue;
                    };
                    let mut saw_proofs = false;
                    for (gk, gv) in group_pairs {
                        if !matches!(gk, CborValue::Text(s) if s == "p") {
                            continue;
                        }
                        let proofs = match gv {
                            CborValue::Array(p) if !p.is_empty() => p,
                            _ => {
                                if strict {
                                    return None;
                                }
                                has_malformed_proof = true;
                                continue;
                            }
                        };
                        saw_proofs = true;
                        for proof in proofs {
                            let amount_opt = match proof.text_key("a") {
                                Some(&CborValue::Unsigned(a)) => Some(a),
                                _ => None,
                            };
                            let amount = match amount_opt {
                                Some(a) if a > 0 && a <= CASHU_MAX_AMOUNT => a,
                                _ => {
                                    if strict {
                                        return None;
                                    }
                                    has_malformed_proof = true;
                                    continue;
                                }
                            };
                            if let Some(CborValue::Text(secret)) = proof.text_key("s") {
                                if !secret.is_empty() && !seen_secrets.insert(secret) {
                                    if strict {
                                        return None;
                                    }
                                    has_malformed_proof = true;
                                    continue;
                                }
                            }
                            if total > CASHU_MAX_AMOUNT - amount {
                                return None;
                            }
                            total += amount;
                            saw_amount = true;
                        }
                    }
                    if !saw_proofs {
                        if strict {
                            return None;
                        }
                        has_malformed_proof = true;
                    }
                }
            }
            _ => {}
        }
    }
    if strict && unit.is_invalid() {
        return None;
    }

    Some(CashuTokenInfo {
        version: "B".to_string(),
        amount: (saw_amount && !has_malformed_proof && !unit.is_invalid()).then_some(total),
        unit: unit.into_value(),
        mint_host,
        memo,
    })
}

// ---------------------------------------------------------------------------
// Full Cryptographic Wallet Token Codec (NUT-00 / NUT-02 / V3 JSON / V4 CBOR)
// ---------------------------------------------------------------------------

/// Canonicalizes a Cashu mint URL: trims whitespace, lowercases scheme and host, strips default
/// ports (`:443` for `https`, `:80` for `http`), strips trailing slashes, and preserves path case.
pub fn canonical_mint_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return trimmed.trim_end_matches('/').to_string();
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    let normalized_hp = if host_port.starts_with('[') {
        if let Some(close) = host_port.find(']') {
            let host = host_port[..=close].to_ascii_lowercase();
            let port_part = &host_port[close + 1..];
            strip_default_port(&scheme, &host, port_part)
        } else {
            host_port.to_ascii_lowercase()
        }
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        strip_default_port(&scheme, &h.to_ascii_lowercase(), &format!(":{p}"))
    } else {
        host_port.to_ascii_lowercase()
    };

    let (path, suffix) = match tail.find(['?', '#']) {
        Some(idx) => (&tail[..idx], &tail[idx..]),
        None => (tail, ""),
    };
    let clean_path = path.trim_end_matches('/');

    let mut out = String::with_capacity(trimmed.len());
    out.push_str(&scheme);
    out.push_str("://");
    if let Some(u) = userinfo {
        out.push_str(u);
        out.push('@');
    }
    out.push_str(&normalized_hp);
    out.push_str(clean_path);
    out.push_str(suffix);
    out
}

fn strip_default_port(scheme: &str, host_lower: &str, port_with_colon: &str) -> String {
    let is_default = (scheme == "https" && port_with_colon == ":443")
        || (scheme == "http" && port_with_colon == ":80");
    if is_default || port_with_colon.is_empty() {
        host_lower.to_string()
    } else {
        format!("{host_lower}{port_with_colon}")
    }
}

/// Derives a NUT-02 v1 keyset ID (`"00"` + 14 lowercase hex chars = 16 chars) from
/// `(amount, compressed_33b_pubkey_hex)` pairs sorted ascending by amount.
fn parse_sorted_keyset_keys(
    keys: &[(u64, String)],
) -> Result<std::collections::BTreeMap<u64, [u8; 33]>, WireError> {
    if keys.is_empty() {
        return Err(WireError::InvalidPayload("empty keyset"));
    }
    let mut sorted = std::collections::BTreeMap::new();
    for (amt, pk_hex) in keys {
        if *amt == 0 {
            return Err(WireError::InvalidPayload("zero amount in keyset"));
        }
        let raw = decode_fixed_hex(pk_hex, 33)?;
        let mut arr = [0u8; 33];
        arr.copy_from_slice(&raw);
        if sorted.insert(*amt, arr).is_some() {
            return Err(WireError::InvalidPayload("duplicate amount in keyset"));
        }
    }
    Ok(sorted)
}

pub fn cashu_derive_nut02_v1_keyset_id(keys: &[(u64, String)]) -> Result<String, WireError> {
    let sorted = parse_sorted_keyset_keys(keys)?;
    let mut hasher = Sha256::new();
    for raw in sorted.values() {
        hasher.update(raw);
    }
    let digest = hasher.finalize();
    Ok(format!("00{}", hex::encode(&digest[..7])))
}

/// Derives a NUT-02 v2 keyset ID (`"01"` + 64 lowercase hex chars = 66 chars) from
/// amount/pubkey pairs, unit, optional non-zero `input_fee_ppk`, and optional `final_expiry`.
pub fn cashu_derive_nut02_v2_keyset_id(
    keys: &[(u64, String)],
    unit: &str,
    input_fee_ppk: u64,
    final_expiry: Option<u64>,
) -> Result<String, WireError> {
    if keys.is_empty() || unit.trim().is_empty() {
        return Err(WireError::InvalidPayload("empty keyset or unit"));
    }
    if input_fee_ppk > CASHU_MAX_INPUT_FEE_PPK {
        return Err(WireError::InvalidPayload("input_fee_ppk exceeds cap"));
    }
    let sorted = parse_sorted_keyset_keys(keys)?;
    let mut preimage = String::new();
    for (idx, (amt, raw)) in sorted.iter().enumerate() {
        if idx > 0 {
            preimage.push(',');
        }
        preimage.push_str(&amt.to_string());
        preimage.push(':');
        preimage.push_str(&hex::encode(raw));
    }
    preimage.push_str("|unit:");
    preimage.push_str(&unit.trim().to_ascii_lowercase());
    if input_fee_ppk > 0 {
        preimage.push_str("|input_fee_ppk:");
        preimage.push_str(&input_fee_ppk.to_string());
    }
    if let Some(exp) = final_expiry {
        preimage.push_str("|final_expiry:");
        preimage.push_str(&exp.to_string());
    }
    let digest = Sha256::digest(preimage.as_bytes());
    Ok(format!("01{}", hex::encode(digest)))
}

/// Verifies that a mint-advertised `keyset_id` cryptographically commits to the returned keys
/// under NUT-02 v1 (`"00"` + 14 hex) or v2 (`"01"` + 64 hex).
pub fn cashu_verify_keyset_id_commitment(
    advertised_id: &str,
    keys: &[(u64, String)],
    unit: &str,
    input_fee_ppk: u64,
    final_expiry: Option<u64>,
) -> bool {
    let lower = advertised_id.trim().to_ascii_lowercase();
    if lower.len() == 16 && lower.starts_with("00") {
        cashu_derive_nut02_v1_keyset_id(keys).is_ok_and(|derived| derived == lower)
    } else if lower.len() == 66 && lower.starts_with("01") {
        cashu_derive_nut02_v2_keyset_id(keys, unit, input_fee_ppk, final_expiry)
            .is_ok_and(|derived| derived == lower)
    } else {
        false
    }
}

fn decode_fixed_hex(s: &str, expected_bytes: usize) -> Result<Vec<u8>, WireError> {
    let trimmed = s.trim();
    if trimmed.len() != expected_bytes * 2 {
        return Err(WireError::InvalidPayload("invalid hex field length"));
    }
    hex::decode(trimmed).map_err(|_| WireError::InvalidPayload("invalid hex field"))
}

fn validate_keyset_id(id: &str) -> Result<String, WireError> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(WireError::InvalidPayload("invalid Cashu keyset id"));
    }
    Ok(trimmed.to_string())
}

fn validate_dleq(dleq: &CashuDleq) -> Result<CashuDleq, WireError> {
    let e = hex::encode(decode_fixed_hex(&dleq.e, 32)?);
    let s = hex::encode(decode_fixed_hex(&dleq.s, 32)?);
    let r = match &dleq.r {
        Some(raw) => Some(hex::encode(decode_fixed_hex(raw, 32)?)),
        None => None,
    };
    Ok(CashuDleq { e, s, r })
}

fn validate_proof(proof: &CashuProof) -> Result<CashuProof, WireError> {
    let id = validate_keyset_id(&proof.id)?;
    if proof.amount == 0 || proof.amount > CASHU_MAX_AMOUNT as u64 {
        return Err(WireError::InvalidPayload("invalid Cashu proof amount"));
    }
    if proof.secret.is_empty() || proof.secret.len() > 2048 {
        return Err(WireError::InvalidPayload("invalid Cashu proof secret"));
    }
    let c = hex::encode(decode_fixed_hex(&proof.c, 33)?);
    let dleq = match &proof.dleq {
        Some(d) => Some(validate_dleq(d)?),
        None => None,
    };
    Ok(CashuProof {
        id,
        amount: proof.amount,
        secret: proof.secret.clone(),
        c,
        dleq,
    })
}

/// Decodes a Cashu V3 (`cashuA`) or V4 (`cashuB`) token (or `cashu:` / `cashu://` URI) into
/// complete, validated cryptographic `CashuToken`s (one per distinct canonical mint URL).
///
/// Enforces wallet-mode security limits: `<= 256` proofs, aggregate amount `<= 2.1 * 10^15`,
/// duplicate key rejection, duplicate `(mint, keyset_id, secret)` rejection, 33-byte SEC1 `C`
/// validation, and 32-byte DLEQ scalar validation.
pub fn cashu_decode_full_tokens(raw: &str) -> Result<Vec<CashuToken>, WireError> {
    let bare = cashu_bare_token(raw).ok_or(WireError::InvalidPayload("invalid Cashu token"))?;
    let version = bare.as_bytes()[5];
    let payload = decode_base64_url(&bare[6..])
        .ok_or(WireError::InvalidPayload("invalid Cashu base64url payload"))?;
    match version {
        b'A' => decode_full_v3(&payload),
        b'B' => decode_full_v4(&payload).map(|tok| vec![tok]),
        _ => Err(WireError::InvalidPayload("unsupported Cashu token version")),
    }
}

fn decode_full_v3(payload: &[u8]) -> Result<Vec<CashuToken>, WireError> {
    let json_str =
        core::str::from_utf8(payload).map_err(|_| WireError::InvalidPayload("invalid UTF-8"))?;
    let root = JsonScanner::new(json_str, true)
        .parse_complete()
        .ok_or(WireError::InvalidPayload("malformed V3 Cashu JSON"))?;
    let entries = root
        .get("token")
        .and_then(JsonVal::as_array)
        .filter(|a| !a.is_empty())
        .ok_or(WireError::MissingRequiredField("token"))?;

    let unit = match root.get("unit") {
        None | Some(JsonVal::Null) => "sat".to_string(),
        Some(JsonVal::Str(s)) => match ParsedUnit::parse(s) {
            ParsedUnit::Valid(u) => u,
            ParsedUnit::Omitted => "sat".to_string(),
            ParsedUnit::Invalid => return Err(WireError::InvalidPayload("invalid Cashu unit")),
        },
        Some(_) => return Err(WireError::InvalidPayload("invalid Cashu unit")),
    };
    let memo = match root.get("memo") {
        None | Some(JsonVal::Null) => None,
        Some(JsonVal::Str(s)) => {
            if s.is_empty() {
                None
            } else {
                Some(s.clone())
            }
        }
        Some(_) => return Err(WireError::InvalidPayload("invalid Cashu memo")),
    };

    let mut mint_order: Vec<String> = Vec::new();
    let mut proofs_by_mint: Vec<(String, Vec<CashuProof>)> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut total_proofs = 0usize;
    let mut total_amount = 0u64;

    for entry in entries {
        let mint_raw = entry
            .get("mint")
            .and_then(JsonVal::as_str)
            .ok_or(WireError::MissingRequiredField("mint"))?;
        let mint_url = canonical_mint_url(mint_raw);
        if mint_url.is_empty() || !mint_url.contains("://") {
            return Err(WireError::InvalidPayload("invalid Cashu mint URL"));
        }
        let proofs = entry
            .get("proofs")
            .and_then(JsonVal::as_array)
            .filter(|a| !a.is_empty())
            .ok_or(WireError::MissingRequiredField("proofs"))?;

        let mut parsed_proofs = Vec::with_capacity(proofs.len());
        for p in proofs {
            total_proofs += 1;
            if total_proofs > CASHU_WALLET_MAX_PROOFS_PER_TOKEN {
                return Err(WireError::InvalidPayload("too many Cashu proofs"));
            }
            let id = p
                .get("id")
                .and_then(JsonVal::as_str)
                .ok_or(WireError::MissingRequiredField("proof.id"))?;
            let amount_i64 = match p.get("amount") {
                Some(JsonVal::Int(v)) if *v > 0 && *v <= CASHU_MAX_AMOUNT => *v,
                _ => return Err(WireError::InvalidPayload("invalid proof amount")),
            };
            let secret = p
                .get("secret")
                .and_then(JsonVal::as_str)
                .ok_or(WireError::MissingRequiredField("proof.secret"))?;
            let c_hex = p
                .get("C")
                .and_then(JsonVal::as_str)
                .ok_or(WireError::MissingRequiredField("proof.C"))?;
            let dleq = match p.get("dleq") {
                None | Some(JsonVal::Null) => None,
                Some(d) => {
                    let e = d
                        .get("e")
                        .and_then(JsonVal::as_str)
                        .ok_or(WireError::MissingRequiredField("dleq.e"))?;
                    let s = d
                        .get("s")
                        .and_then(JsonVal::as_str)
                        .ok_or(WireError::MissingRequiredField("dleq.s"))?;
                    let r = match d.get("r") {
                        None | Some(JsonVal::Null) => None,
                        Some(JsonVal::Str(rs)) => Some(rs.clone()),
                        Some(_) => return Err(WireError::InvalidPayload("invalid dleq.r")),
                    };
                    Some(CashuDleq {
                        e: e.to_string(),
                        s: s.to_string(),
                        r,
                    })
                }
            };
            let validated = validate_proof(&CashuProof {
                id: id.to_string(),
                amount: amount_i64 as u64,
                secret: secret.to_string(),
                c: c_hex.to_string(),
                dleq,
            })?;
            if !seen.insert((mint_url.clone(), validated.secret.clone())) {
                return Err(WireError::InvalidPayload("duplicate Cashu proof in token"));
            }
            total_amount = total_amount
                .checked_add(validated.amount)
                .filter(|&sum| sum <= CASHU_MAX_AMOUNT as u64)
                .ok_or(WireError::InvalidPayload("Cashu token amount overflow"))?;
            parsed_proofs.push(validated);
        }

        if let Some((_, existing)) = proofs_by_mint.iter_mut().find(|(m, _)| m == &mint_url) {
            existing.extend(parsed_proofs);
        } else {
            mint_order.push(mint_url.clone());
            proofs_by_mint.push((mint_url, parsed_proofs));
        }
    }

    Ok(proofs_by_mint
        .into_iter()
        .map(|(mint_url, proofs)| CashuToken {
            mint_url,
            unit: unit.clone(),
            memo: memo.clone(),
            proofs,
        })
        .collect())
}

fn cbor_bytes_or_hex(val: &CborValue, expected_len: Option<usize>) -> Result<String, WireError> {
    match val {
        CborValue::Bytes(b) => {
            if let Some(exp) = expected_len {
                if b.len() != exp {
                    return Err(WireError::InvalidPayload("invalid CBOR byte length"));
                }
            }
            if b.is_empty() {
                return Err(WireError::InvalidPayload("empty CBOR byte field"));
            }
            Ok(hex::encode(b))
        }
        CborValue::Text(s) => {
            if let Some(exp) = expected_len {
                Ok(hex::encode(decode_fixed_hex(s, exp)?))
            } else {
                validate_keyset_id(s)
            }
        }
        _ => Err(WireError::InvalidPayload("expected CBOR bytes or text")),
    }
}

fn decode_full_v4(payload: &[u8]) -> Result<CashuToken, WireError> {
    let root = CborReader::new_wallet(payload)
        .parse_complete()
        .ok_or(WireError::InvalidPayload("malformed V4 Cashu CBOR"))?;
    let CborValue::Map(_) = root else {
        return Err(WireError::InvalidPayload("V4 Cashu root must be CBOR map"));
    };

    let mint_raw = match root.text_key("m") {
        Some(CborValue::Text(s)) => s.as_str(),
        _ => return Err(WireError::MissingRequiredField("m")),
    };
    let mint_url = canonical_mint_url(mint_raw);
    if mint_url.is_empty() || !mint_url.contains("://") {
        return Err(WireError::InvalidPayload("invalid Cashu mint URL"));
    }

    let unit = match root.text_key("u") {
        None => "sat".to_string(),
        Some(CborValue::Text(s)) => match ParsedUnit::parse(s) {
            ParsedUnit::Valid(u) => u,
            ParsedUnit::Omitted => "sat".to_string(),
            ParsedUnit::Invalid => return Err(WireError::InvalidPayload("invalid Cashu unit")),
        },
        Some(_) => return Err(WireError::InvalidPayload("invalid Cashu unit")),
    };

    let memo = match root.text_key("d") {
        None => None,
        Some(CborValue::Text(s)) => (!s.is_empty()).then(|| s.clone()),
        Some(_) => return Err(WireError::InvalidPayload("invalid Cashu memo")),
    };

    let groups = match root.text_key("t") {
        Some(CborValue::Array(g)) if !g.is_empty() => g,
        _ => return Err(WireError::MissingRequiredField("t")),
    };

    let mut proofs_out: Vec<CashuProof> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut total_amount = 0u64;

    for group in groups {
        let CborValue::Map(_) = group else {
            return Err(WireError::InvalidPayload("V4 proof group must be map"));
        };
        let keyset_val = group
            .text_key("i")
            .ok_or(WireError::MissingRequiredField("t[].i"))?;
        let keyset_id = cbor_bytes_or_hex(keyset_val, None)?;
        let proof_arr = match group.text_key("p") {
            Some(CborValue::Array(p)) if !p.is_empty() => p,
            _ => return Err(WireError::MissingRequiredField("t[].p")),
        };

        for proof in proof_arr {
            if proofs_out.len() >= CASHU_WALLET_MAX_PROOFS_PER_TOKEN {
                return Err(WireError::InvalidPayload("too many Cashu proofs"));
            }
            let amount_i64 = match proof.text_key("a") {
                Some(&CborValue::Unsigned(a)) if a > 0 && a <= CASHU_MAX_AMOUNT => a,
                _ => return Err(WireError::InvalidPayload("invalid V4 proof amount")),
            };
            let secret = match proof.text_key("s") {
                Some(CborValue::Text(s)) if !s.is_empty() => s.clone(),
                _ => return Err(WireError::MissingRequiredField("p[].s")),
            };
            let c_val = proof
                .text_key("c")
                .ok_or(WireError::MissingRequiredField("p[].c"))?;
            let c_hex = cbor_bytes_or_hex(c_val, Some(33))?;
            let dleq = match proof.text_key("d") {
                None => None,
                Some(d_map @ CborValue::Map(_)) => {
                    let e = cbor_bytes_or_hex(
                        d_map
                            .text_key("e")
                            .ok_or(WireError::MissingRequiredField("d.e"))?,
                        Some(32),
                    )?;
                    let s = cbor_bytes_or_hex(
                        d_map
                            .text_key("s")
                            .ok_or(WireError::MissingRequiredField("d.s"))?,
                        Some(32),
                    )?;
                    let r = match d_map.text_key("r") {
                        None => None,
                        Some(rv) => Some(cbor_bytes_or_hex(rv, Some(32))?),
                    };
                    Some(CashuDleq { e, s, r })
                }
                Some(_) => return Err(WireError::InvalidPayload("invalid V4 dleq")),
            };

            let validated = validate_proof(&CashuProof {
                id: keyset_id.clone(),
                amount: amount_i64 as u64,
                secret,
                c: c_hex,
                dleq,
            })?;
            if !seen.insert(validated.secret.clone()) {
                return Err(WireError::InvalidPayload("duplicate Cashu proof in token"));
            }
            total_amount = total_amount
                .checked_add(validated.amount)
                .filter(|&sum| sum <= CASHU_MAX_AMOUNT as u64)
                .ok_or(WireError::InvalidPayload("Cashu token amount overflow"))?;
            proofs_out.push(validated);
        }
    }

    if proofs_out.is_empty() {
        return Err(WireError::MissingRequiredField("proofs"));
    }

    Ok(CashuToken {
        mint_url,
        unit,
        memo,
        proofs: proofs_out,
    })
}

fn cbor_write_head(major: u8, value: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if value <= 23 {
        out.push(prefix | (value as u8));
    } else if value <= u64::from(u8::MAX) {
        out.push(prefix | 24);
        out.push(value as u8);
    } else if value <= u64::from(u16::MAX) {
        out.push(prefix | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u64::from(u32::MAX) {
        out.push(prefix | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn cbor_write_bytes(data: &[u8], out: &mut Vec<u8>) {
    cbor_write_head(2, data.len() as u64, out);
    out.extend_from_slice(data);
}

fn cbor_write_text(text: &str, out: &mut Vec<u8>) {
    cbor_write_head(3, text.len() as u64, out);
    out.extend_from_slice(text.as_bytes());
}

/// Encodes a `CashuToken` into a compact NUT-00 V4 (`cashuB`) definite-length CBOR token string.
pub fn cashu_encode_v4_token(token: &CashuToken) -> Result<String, WireError> {
    within_token_limit(encode_v4_of_any_length(token)?)
}

/// Refuses to hand out a token that our own decoder would reject.
fn within_token_limit(encoded: String) -> Result<String, WireError> {
    if encoded.len() > CASHU_MAX_TOKEN_LENGTH {
        return Err(WireError::PayloadTooLarge {
            actual: encoded.len(),
            limit: CASHU_MAX_TOKEN_LENGTH,
        });
    }
    Ok(encoded)
}

fn encode_v4_of_any_length(token: &CashuToken) -> Result<String, WireError> {
    let mint_url = canonical_mint_url(&token.mint_url);
    if mint_url.is_empty() || !mint_url.contains("://") {
        return Err(WireError::InvalidPayload("invalid Cashu mint URL"));
    }
    if token.proofs.is_empty() || token.proofs.len() > CASHU_WALLET_MAX_PROOFS_PER_TOKEN {
        return Err(WireError::InvalidPayload("invalid Cashu proof count"));
    }
    let unit = match ParsedUnit::parse(&token.unit) {
        ParsedUnit::Valid(u) => u,
        ParsedUnit::Omitted => "sat".to_string(),
        ParsedUnit::Invalid => return Err(WireError::InvalidPayload("invalid Cashu unit")),
    };

    // Group validated proofs by canonical keyset ID preserving insertion order, rejecting
    // duplicate secrets and aggregate amount overflows so every encoded token decodes cleanly.
    let mut groups: Vec<(String, Vec<CashuProof>)> = Vec::new();
    let mut seen_secrets: HashSet<String> = HashSet::new();
    let mut total_amount = 0u64;
    for p in &token.proofs {
        let vp = validate_proof(p)?;
        if !seen_secrets.insert(vp.secret.clone()) {
            return Err(WireError::InvalidPayload("duplicate Cashu proof in token"));
        }
        total_amount = total_amount
            .checked_add(vp.amount)
            .filter(|&sum| sum <= CASHU_MAX_AMOUNT as u64)
            .ok_or(WireError::InvalidPayload("Cashu token amount overflow"))?;
        let group_id = if vp.id.len().is_multiple_of(2) && hex::decode(&vp.id).is_ok() {
            vp.id.to_ascii_lowercase()
        } else {
            vp.id.clone()
        };
        if let Some((_, list)) = groups.iter_mut().find(|(id, _)| id == &group_id) {
            list.push(vp);
        } else {
            groups.push((group_id, vec![vp]));
        }
    }

    let memo_opt = token.memo.as_deref().filter(|m| !m.is_empty());
    let root_entries: u64 = 3 + u64::from(memo_opt.is_some());

    let mut cbor = Vec::with_capacity(256);
    cbor_write_head(5, root_entries, &mut cbor);
    cbor_write_text("m", &mut cbor);
    cbor_write_text(&mint_url, &mut cbor);
    cbor_write_text("u", &mut cbor);
    cbor_write_text(&unit, &mut cbor);
    if let Some(m) = memo_opt {
        cbor_write_text("d", &mut cbor);
        cbor_write_text(m, &mut cbor);
    }
    cbor_write_text("t", &mut cbor);
    cbor_write_head(4, groups.len() as u64, &mut cbor);

    for (keyset_id, proofs) in &groups {
        cbor_write_head(5, 2, &mut cbor);
        cbor_write_text("i", &mut cbor);
        if keyset_id.len().is_multiple_of(2) {
            if let Ok(raw_id) = hex::decode(keyset_id) {
                cbor_write_bytes(&raw_id, &mut cbor);
            } else {
                cbor_write_text(keyset_id, &mut cbor);
            }
        } else {
            cbor_write_text(keyset_id, &mut cbor);
        }

        cbor_write_text("p", &mut cbor);
        cbor_write_head(4, proofs.len() as u64, &mut cbor);
        for p in proofs {
            let c_bytes = decode_fixed_hex(&p.c, 33)?;
            struct EncodedDleq {
                e: Vec<u8>,
                s: Vec<u8>,
                r: Option<Vec<u8>>,
            }
            // Pre-validate DLEQ before emitting proof map length so map count is always exact.
            let encoded_dleq: Option<EncodedDleq> = match &p.dleq {
                Some(d) => {
                    let e = decode_fixed_hex(&d.e, 32)?;
                    let s = decode_fixed_hex(&d.s, 32)?;
                    let r = match &d.r {
                        Some(rs) => Some(decode_fixed_hex(rs, 32)?),
                        None => None,
                    };
                    Some(EncodedDleq { e, s, r })
                }
                None => None,
            };
            let field_count = 3 + u64::from(encoded_dleq.is_some());
            cbor_write_head(5, field_count, &mut cbor);
            cbor_write_text("a", &mut cbor);
            cbor_write_head(0, p.amount, &mut cbor);
            cbor_write_text("s", &mut cbor);
            cbor_write_text(&p.secret, &mut cbor);
            cbor_write_text("c", &mut cbor);
            cbor_write_bytes(&c_bytes, &mut cbor);
            if let Some(dleq) = encoded_dleq {
                cbor_write_text("d", &mut cbor);
                cbor_write_head(5, 2 + u64::from(dleq.r.is_some()), &mut cbor);
                cbor_write_text("e", &mut cbor);
                cbor_write_bytes(&dleq.e, &mut cbor);
                cbor_write_text("s", &mut cbor);
                cbor_write_bytes(&dleq.s, &mut cbor);
                if let Some(rb) = dleq.r {
                    cbor_write_text("r", &mut cbor);
                    cbor_write_bytes(&rb, &mut cbor);
                }
            }
        }
    }

    Ok(format!("cashuB{}", URL_SAFE_NO_PAD.encode(&cbor)))
}

/// Encodes a V4 (`cashuB`) token respecting `max_utf8_bytes`, automatically stripping optional
/// DLEQ attachments if the full token exceeds the transport message budget.
pub fn cashu_encode_v4_respecting_limit(
    token: &CashuToken,
    max_utf8_bytes: usize,
) -> Result<String, WireError> {
    let effective_limit = max_utf8_bytes.min(CASHU_MAX_TOKEN_LENGTH);
    let full = encode_v4_of_any_length(token)?;
    if full.len() <= effective_limit {
        return Ok(full);
    }
    if token.proofs.iter().any(|p| p.dleq.is_some()) {
        let mut stripped = token.clone();
        for p in &mut stripped.proofs {
            p.dleq = None;
        }
        let compact = encode_v4_of_any_length(&stripped)?;
        if compact.len() <= effective_limit {
            return Ok(compact);
        }
        return Err(WireError::PayloadTooLarge {
            actual: compact.len(),
            limit: effective_limit,
        });
    }
    Err(WireError::PayloadTooLarge {
        actual: full.len(),
        limit: effective_limit,
    })
}

/// Encodes a `CashuToken` into a legacy NUT-00 V3 (`cashuA`) JSON token string.
pub fn cashu_encode_v3_token(token: &CashuToken) -> Result<String, WireError> {
    let mint_url = canonical_mint_url(&token.mint_url);
    if mint_url.is_empty() || !mint_url.contains("://") {
        return Err(WireError::InvalidPayload("invalid Cashu mint URL"));
    }
    if token.proofs.is_empty() || token.proofs.len() > CASHU_WALLET_MAX_PROOFS_PER_TOKEN {
        return Err(WireError::InvalidPayload("invalid Cashu proof count"));
    }
    let unit = match ParsedUnit::parse(&token.unit) {
        ParsedUnit::Valid(u) => u,
        ParsedUnit::Omitted => "sat".to_string(),
        ParsedUnit::Invalid => return Err(WireError::InvalidPayload("invalid Cashu unit")),
    };
    let mut proofs = Vec::with_capacity(token.proofs.len());
    let mut seen_secrets: HashSet<String> = HashSet::new();
    let mut total_amount = 0u64;
    for p in &token.proofs {
        let vp = validate_proof(p)?;
        if !seen_secrets.insert(vp.secret.clone()) {
            return Err(WireError::InvalidPayload("duplicate Cashu proof in token"));
        }
        total_amount = total_amount
            .checked_add(vp.amount)
            .filter(|&sum| sum <= CASHU_MAX_AMOUNT as u64)
            .ok_or(WireError::InvalidPayload("Cashu token amount overflow"))?;
        proofs.push(vp);
    }

    #[derive(Serialize)]
    struct V3Entry<'a> {
        mint: &'a str,
        proofs: &'a [CashuProof],
    }
    #[derive(Serialize)]
    struct V3Root<'a> {
        token: [V3Entry<'a>; 1],
        unit: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        memo: Option<&'a str>,
    }

    let root = V3Root {
        token: [V3Entry {
            mint: &mint_url,
            proofs: &proofs,
        }],
        unit: &unit,
        memo: token.memo.as_deref().filter(|m| !m.is_empty()),
    };
    let json = serde_json::to_vec(&root)
        .map_err(|_| WireError::InvalidPayload("failed to serialize V3 Cashu JSON"))?;
    within_token_limit(format!("cashuA{}", URL_SAFE_NO_PAD.encode(json)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    fn v3(json: &str) -> String {
        format!("cashuA{}", URL_SAFE_NO_PAD.encode(json.as_bytes()))
    }

    fn cbor_head(major: u8, val: usize) -> Vec<u8> {
        if val <= 23 {
            vec![(major << 5) | (val as u8)]
        } else if val <= 255 {
            vec![(major << 5) | 24, val as u8]
        } else {
            vec![(major << 5) | 25, (val >> 8) as u8, (val & 0xff) as u8]
        }
    }

    fn cbor_uint(val: usize) -> Vec<u8> {
        cbor_head(0, val)
    }

    fn cbor_text(s: &str) -> Vec<u8> {
        let mut out = cbor_head(3, s.len());
        out.extend_from_slice(s.as_bytes());
        out
    }

    fn cbor_array(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = cbor_head(4, items.len());
        for it in items {
            out.extend_from_slice(it);
        }
        out
    }

    fn cbor_map(pairs: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut out = cbor_head(5, pairs.len());
        for (k, v) in pairs {
            out.extend_from_slice(&cbor_text(k));
            out.extend_from_slice(v);
        }
        out
    }

    #[test]
    fn v3_strict_and_permissive_duplicate_key_and_metadata_sanitization() {
        let tok = v3(
            r#"{"token":[{"mint":"https://MINT.example.com/path","proofs":[{"amount":1},{"amount":4},{"amount":16}]}],"unit":"sat","memo":" lunch\n"}"#,
        );
        let info = cashu_decode_token(&tok, true).unwrap();
        assert_eq!(info.version, "A");
        assert_eq!(info.amount, Some(21));
        assert_eq!(info.unit.as_deref(), Some("sat"));
        assert_eq!(info.mint_host.as_deref(), Some("mint.example.com"));
        assert_eq!(info.memo.as_deref(), Some("lunch"));

        // Duplicate keys including \u0061 escape rejected in strict mode, last wins in permissive
        let dup_esc = v3(r#"{"token":[{"proofs":[{"amount":1,"\u0061mount":4}]}]}"#);
        assert!(cashu_decode_token(&dup_esc, true).is_none());
        assert_eq!(cashu_decode_token(&dup_esc, false).unwrap().amount, Some(4));

        // Fractional, zero, negative, bool, overflow rejected in strict mode
        for bad in [
            r#"{"token":[{"proofs":[{"amount":0}]}]}"#,
            r#"{"token":[{"proofs":[{"amount":1.5}]}]}"#,
            r#"{"token":[{"proofs":[{"amount":-1}]}]}"#,
            r#"{"token":[{"proofs":[{"amount":true}]}]}"#,
            r#"{"token":[{"proofs":[{"amount":2100000000000000},{"amount":1}]}]}"#,
        ] {
            assert!(
                cashu_decode_token(&v3(bad), true).is_none(),
                "expected reject for {bad}"
            );
        }
    }

    #[test]
    fn v4_cbor_strict_permissive_duplicates_and_nesting() {
        let proofs = cbor_array(&[
            cbor_map(&[("a", cbor_uint(1))]),
            cbor_map(&[("a", cbor_uint(4))]),
            cbor_map(&[("a", cbor_uint(16))]),
        ]);
        let group = cbor_map(&[("p", proofs)]);
        let payload = cbor_map(&[
            ("m", cbor_text("https://mint.example.com")),
            ("u", cbor_text("sat")),
            ("t", cbor_array(std::slice::from_ref(&group))),
        ]);
        let tok = format!("cashuB{}", URL_SAFE_NO_PAD.encode(&payload));
        let info = cashu_decode_token(&tok, true).unwrap();
        assert_eq!(info.version, "B");
        assert_eq!(info.amount, Some(21));
        assert_eq!(info.mint_host.as_deref(), Some("mint.example.com"));

        // Trailing garbage rejected in strict mode, falls back to generic B chip in permissive
        let mut with_trailing = payload.clone();
        with_trailing.push(0);
        let tok_trailing = format!("cashuB{}", URL_SAFE_NO_PAD.encode(&with_trailing));
        assert!(cashu_decode_token(&tok_trailing, true).is_none());
        let perm = cashu_decode_token(&tok_trailing, false).unwrap();
        assert_eq!(perm.version, "B");
        assert_eq!(perm.amount, None);

        // Duplicate CBOR key rejected even in permissive (amount == None)
        let dup_payload = cbor_map(&[
            ("t", cbor_array(std::slice::from_ref(&group))),
            ("t", cbor_array(std::slice::from_ref(&group))),
        ]);
        let dup_tok = format!("cashuB{}", URL_SAFE_NO_PAD.encode(&dup_payload));
        assert!(cashu_decode_token(&dup_tok, true).is_none());
        assert_eq!(cashu_decode_token(&dup_tok, false).unwrap().amount, None);

        // Deeply nested CBOR fails closed
        let mut nested = vec![0u8];
        for _ in 0..20 {
            let mut next = vec![0x81u8];
            next.extend_from_slice(&nested);
            nested = next;
        }
        let nested_tok = format!("cashuB{}", URL_SAFE_NO_PAD.encode(&nested));
        assert!(cashu_decode_token(&nested_tok, true).is_none());
    }

    #[test]
    fn arbitrary_unicode_text_never_panics() {
        // Byte offsets 6 and 8 fall inside a multi-byte char in each of these.
        for text in [
            "hello 👍",
            "Hi Привет",
            "cashuAx%C3%A9zzzzzz",
            "cashu:é👍",
            "cashu:/é/cashuAAAAAAA",
            "日本語テキスト",
            "é",
            "",
        ] {
            assert_eq!(cashu_bare_token(text), None, "{text}");
            assert_eq!(cashu_decode_token(text, false), None, "{text}");
            assert_eq!(cashu_decode_token(text, true), None, "{text}");
            assert_eq!(cashu_wallet_uri(text), None, "{text}");
            assert_eq!(cashu_web_redeem_uri(text), None, "{text}");
            let _ = cashu_extract_tokens(text, 4);
        }
        let tok = v3(r#"{"token":[{"proofs":[{"amount":1}]}]}"#);
        assert_eq!(
            cashu_extract_tokens(&format!("👍é{tok}é👍"), 4),
            vec![tok.clone()]
        );
        assert_eq!(cashu_bare_token(&format!("CASHU://{tok}")), Some(tok));
    }

    #[test]
    fn long_multibyte_memo_with_escapes_round_trips() {
        let memo = "né👍".repeat(100);
        let tok = v3(&format!(
            r#"{{"token":[{{"proofs":[{{"amount":1}}]}}],"memo":"\u00e9{memo}\\"}}"#
        ));
        let expected: String = format!("é{memo}").chars().take(80).collect();
        assert_eq!(
            cashu_decode_token(&tok, true).unwrap().memo.as_deref(),
            Some(expected.as_str())
        );
        // Unterminated string and raw control characters still fail closed.
        assert!(cashu_decode_token(&v3("{\"token\":\"é"), false).is_none());
        assert!(cashu_decode_token(&v3("{\"token\":\"é\u{1}\"}"), false).is_none());
    }

    #[test]
    fn amount_is_withheld_when_any_proof_or_unit_is_untrustworthy() {
        // Partial sums, double-counted secrets, and malformed units must not display an amount.
        for bad in [
            r#"{"token":[{"proofs":[{"amount":5},{"amount":"x"}]}]}"#,
            r#"{"token":[{"proofs":[{"amount":5}]},{"proofs":[]}]}"#,
            r#"{"token":[{"proofs":[{"amount":5}]},7]}"#,
            r#"{"token":[{"mint":"https://m.example","proofs":[{"amount":5,"secret":"s"},{"amount":5,"secret":"s"}]}]}"#,
            r#"{"token":[{"mint":"https://m.example","proofs":[{"amount":5,"secret":"s"}]},{"mint":"https://m.example/","proofs":[{"amount":5,"secret":"s"}]}]}"#,
            r#"{"token":[{"proofs":[{"amount":5}]}],"unit":"not a unit!"}"#,
            r#"{"token":[{"proofs":[{"amount":5}]}],"unit":7}"#,
        ] {
            assert_eq!(
                cashu_decode_token(&v3(bad), false).unwrap().amount,
                None,
                "{bad}"
            );
            assert!(cashu_decode_token(&v3(bad), true).is_none(), "{bad}");
        }
        // The same secret at two different mints is two distinct proofs; null unit is omitted.
        let ok = v3(
            r#"{"token":[{"mint":"https://a.example","proofs":[{"amount":5,"secret":"s"}]},{"mint":"https://b.example","proofs":[{"amount":6,"secret":"s"}]}],"unit":null}"#,
        );
        assert_eq!(cashu_decode_token(&ok, true).unwrap().amount, Some(11));

        let proof = |amount: usize, secret: &str| {
            cbor_map(&[("a", cbor_uint(amount)), ("s", cbor_text(secret))])
        };
        let v4 = |proofs: &[Vec<u8>], unit: Vec<u8>| {
            let group = cbor_map(&[("p", cbor_array(proofs))]);
            let payload = cbor_map(&[("u", unit), ("t", cbor_array(&[group]))]);
            format!("cashuB{}", URL_SAFE_NO_PAD.encode(&payload))
        };
        let good = v4(&[proof(1, "x"), proof(2, "y")], cbor_text("sat"));
        assert_eq!(cashu_decode_token(&good, true).unwrap().amount, Some(3));
        for bad in [
            v4(&[proof(1, "x"), proof(1, "x")], cbor_text("sat")),
            v4(&[proof(1, "x"), cbor_uint(1)], cbor_text("sat")),
            v4(&[proof(1, "x")], cbor_uint(1)),
        ] {
            assert!(cashu_decode_token(&bad, true).is_none());
            assert_eq!(cashu_decode_token(&bad, false).unwrap().amount, None);
        }
    }

    #[test]
    fn extract_tokens_dedups_and_strips_punctuation() {
        let t1 = v3(r#"{"token":[{"proofs":[{"amount":1}]}]}"#);
        let t2 = v3(r#"{"token":[{"proofs":[{"amount":2}]}]}"#);
        let text = format!("cashu:{t1} and cashu://{t1} then {t2}.");
        assert_eq!(cashu_extract_tokens(&text, 2), vec![t1.clone(), t2]);
        assert_eq!(cashu_bare_token(&format!("cashu%3A{t1}")), Some(t1.clone()));
        assert!(cashu_bare_token(&format!("{t1}.")).is_none());
    }

    #[test]
    fn full_v4_and_v3_wallet_token_roundtrip_dleq_limit_and_nut02_keysets() {
        let token = CashuToken {
            mint_url: "HTTPS://Mint.Example.COM:443/SubPath/".into(),
            unit: "sat".into(),
            memo: Some("coffee".into()),
            proofs: vec![
                CashuProof {
                    id: "00ad268c4d1f5826".into(),
                    amount: 8,
                    secret: "secret-one".into(),
                    c: format!("02{}", "11".repeat(32)),
                    dleq: Some(CashuDleq {
                        e: "aa".repeat(32),
                        s: "bb".repeat(32),
                        r: Some("cc".repeat(32)),
                    }),
                },
                CashuProof {
                    id: "00ad268c4d1f5826".into(),
                    amount: 16,
                    secret: "secret-two".into(),
                    c: format!("03{}", "22".repeat(32)),
                    dleq: None,
                },
            ],
        };

        let v4 = cashu_encode_v4_token(&token).unwrap();
        assert!(v4.starts_with("cashuB"));
        let decoded_v4 = cashu_decode_full_tokens(&v4).unwrap();
        assert_eq!(decoded_v4.len(), 1);
        assert_eq!(decoded_v4[0].mint_url, "https://mint.example.com/SubPath");
        assert_eq!(decoded_v4[0].unit, "sat");
        assert_eq!(decoded_v4[0].memo.as_deref(), Some("coffee"));
        assert_eq!(decoded_v4[0].proofs, token.proofs);

        // Tight limit forces DLEQ stripping while keeping valid V4 token
        let compact = cashu_encode_v4_respecting_limit(&token, v4.len() - 10).unwrap();
        assert!(compact.len() < v4.len());
        let decoded_compact = cashu_decode_full_tokens(&compact).unwrap();
        assert!(decoded_compact[0].proofs[0].dleq.is_none());

        // V3 roundtrip
        let v3_str = cashu_encode_v3_token(&token).unwrap();
        assert!(v3_str.starts_with("cashuA"));
        let decoded_v3 = cashu_decode_full_tokens(&v3_str).unwrap();
        assert_eq!(decoded_v3[0].proofs, token.proofs);

        // NUT-02 v1 & v2 keyset ID commitment verification
        let keys = vec![
            (2u64, format!("02{}", "22".repeat(32))),
            (1u64, format!("02{}", "11".repeat(32))),
        ];
        let v1_id = cashu_derive_nut02_v1_keyset_id(&keys).unwrap();
        assert_eq!(v1_id.len(), 16);
        assert!(v1_id.starts_with("00"));
        assert!(cashu_verify_keyset_id_commitment(
            &v1_id, &keys, "sat", 0, None
        ));

        let v2_id =
            cashu_derive_nut02_v2_keyset_id(&keys, "sat", 100, Some(1_900_000_000)).unwrap();
        assert_eq!(v2_id.len(), 66);
        assert!(v2_id.starts_with("01"));
        assert!(cashu_verify_keyset_id_commitment(
            &v2_id,
            &keys,
            "SAT",
            100,
            Some(1_900_000_000)
        ));
        // Wrong fee or expiry breaks v2 commitment
        assert!(!cashu_verify_keyset_id_commitment(
            &v2_id, &keys, "sat", 0, None
        ));
    }
}
