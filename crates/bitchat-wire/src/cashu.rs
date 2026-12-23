//! Bounded, display-only Cashu V3 (`cashuA`, JSON) & V4 (`cashuB`, CBOR) token decoder.
//!
//! Shared across Android (`CashuTokenDecoder.kt`) and iOS (`CashuTokenDecoder.swift`,
//! `CashuCBORReader.swift`). Tokens are bearer instruments parsed from untrusted chat
//! messages, so every path is strictly bounds-checked, depth-capped, duplicate-key-checked,
//! and panic-free.

use std::collections::{BTreeSet, HashSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

/// Default maximum accepted token length in characters (Android `MAX_TOKEN_LENGTH = 60_000`).
pub const CASHU_MAX_TOKEN_LENGTH: usize = 60_000;
/// Maximum per-proof and total amount sanity cap (`2.1 * 10^15`, order of total sats).
pub const CASHU_MAX_AMOUNT: i64 = 2_100_000_000_000_000;
/// Maximum nesting depth for both JSON (V3) and CBOR (V4).
pub const CASHU_MAX_NESTING_DEPTH: usize = 16;
/// Maximum CBOR items parsed in one V4 token.
pub const CASHU_MAX_CBOR_ITEMS: usize = 50_000;
/// Maximum array/map entries in a single CBOR container.
pub const CASHU_MAX_CBOR_CONTAINER_LEN: usize = 10_000;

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
    let mut token = raw.trim().to_owned();
    if token.contains('%') {
        token = percent_decode(&token)?;
    }
    // `raw` is arbitrary chat text: byte offsets 6 and 8 may fall inside a multi-byte char.
    let stripped = strip_ascii_prefix_ignore_case(&token, "cashu://")
        .or_else(|| strip_ascii_prefix_ignore_case(&token, "cashu:"))
        .unwrap_or(token.as_str());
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
    let mut seen_secrets: HashSet<(&str, &str)> = HashSet::new();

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
            .map_or("", |m| m.trim().trim_end_matches('/'));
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
                if !secret.is_empty() && !seen_secrets.insert((mint, secret)) {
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
}

impl<'a> CborReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            index: 0,
            item_budget: CASHU_MAX_CBOR_ITEMS,
        }
    }

    pub(crate) fn parse_complete(&mut self) -> Option<CborValue> {
        let value = self.parse_value(0)?;
        (self.index == self.bytes.len()).then_some(value)
    }

    fn parse_value(&mut self, depth: usize) -> Option<CborValue> {
        if depth >= CASHU_MAX_NESTING_DEPTH || self.item_budget == 0 {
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
                self.read_bytes(argument)?;
                Some(CborValue::Opaque)
            }
            3 => {
                let raw = self.read_bytes(argument)?;
                let text = core::str::from_utf8(raw).ok()?.to_owned();
                Some(CborValue::Text(text))
            }
            4 => {
                let count = usize::try_from(argument).ok()?;
                if count > CASHU_MAX_CBOR_CONTAINER_LEN || count > self.item_budget {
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
                if count > CASHU_MAX_CBOR_CONTAINER_LEN || count > self.item_budget / 2 {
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
}
