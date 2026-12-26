use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::Url;

/// Canonical built-in default Nostr DM relays shared between `bitchat-ios` and `bitchat-android`.
pub const BUILT_IN_DM_RELAYS: [&str; 4] = [
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://offchain.pub",
];

/// Return the canonical default DM relay list as owned `String`s.
pub fn default_dm_relays() -> Vec<String> {
    BUILT_IN_DM_RELAYS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Normalize and security-validate a Nostr relay URL.
///
/// Rules matching `bitchat-ios` `NostrRelayURL.swift` & `NostrProtocol+MeshBridge.swift`:
/// - Trims whitespace; rejects empty or >1024-char inputs
/// - `wss://` / `https://` -> `wss://` (strips default port 443)
/// - `ws://` / `http://` -> `ws://` ONLY for valid `.onion` hosts (strips default port 80);
///   rejects cleartext WebSockets on the public internet
/// - Rejects credentials / empty userinfo (`@`), query strings, raw percent-encoded hostnames,
///   single-label/internal/reserved domains (even with trailing DNS root dot), and all
///   non-global IPv4/IPv6 addresses (SSRF hardening)
/// - Lowercases host, removes trailing DNS root dot, trailing lone `/` path, and `#fragment`
pub fn normalize_relay_url(raw: &str, default_scheme: Option<&str>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return None;
    }

    let candidate = if !trimmed.contains("://") {
        let scheme = default_scheme?;
        format!("{scheme}://{trimmed}")
    } else {
        trimmed.to_string()
    };

    // Inspect raw authority before `url::Url::parse` percent-decodes hosts or discards empty `@`.
    let (raw_scheme, after_scheme) = candidate.split_once("://")?;
    if raw_scheme.is_empty()
        || !raw_scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let raw_authority = after_scheme
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or_default();
    if raw_authority.is_empty() || raw_authority.contains('@') || raw_authority.contains('%') {
        return None;
    }
    if is_single_label_raw_authority(raw_authority) {
        return None;
    }

    let mut parsed = Url::parse(&candidate).ok()?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.port() == Some(0)
    {
        return None;
    }

    let raw_host = parsed.host_str()?.to_ascii_lowercase();
    if raw_host.is_empty() || raw_host.contains('%') {
        return None;
    }

    // Strip a single trailing DNS root dot before validation (prevents `localhost.` bypass
    // while allowing valid FQDN `.onion.` hosts). Reject double trailing dots (`..`).
    let normalized_host = if let Some(stripped) = raw_host.strip_suffix('.') {
        if stripped.is_empty() || stripped.ends_with('.') {
            return None;
        }
        stripped
    } else {
        raw_host.as_str()
    };

    if is_disallowed_remote_host(normalized_host) {
        return None;
    }

    let is_onion = is_valid_onion_host(normalized_host);
    if normalized_host.ends_with(".onion") && !is_onion {
        return None;
    }

    let target_scheme = match parsed.scheme() {
        "wss" | "https" => "wss",
        "ws" | "http" => {
            if !is_onion {
                return None;
            }
            "ws"
        }
        _ => return None,
    };

    if normalized_host != raw_host {
        parsed.set_host(Some(normalized_host)).ok()?;
    }
    parsed.set_scheme(target_scheme).ok()?;
    if (target_scheme == "wss" && parsed.port() == Some(443))
        || (target_scheme == "ws" && parsed.port() == Some(80))
    {
        parsed.set_port(None).ok()?;
    }
    parsed.set_fragment(None);

    let mut out = parsed.to_string();
    if parsed.path() == "/" && out.ends_with('/') {
        out.pop();
    }
    Some(out)
}

/// Validates a public remote HTTPS URL (e.g. Blossom encrypted media host), blocking
/// non-HTTPS schemes, credentials, percent-encoded hostnames, `.onion`, and all
/// non-global/private/loopback/internal hosts (SSRF hardening).
pub fn validate_remote_https_url(raw: &str) -> Option<String> {
    validate_remote_https_url_with_options(raw, false)
}

/// Validates a remote HTTPS URL with configurable `.onion` allowance (for Tor-routed
/// self-hosted Blossom servers).
///
/// - Enforces `<= 1024` bytes and case-insensitive `https://` scheme (cleartext `http://` is
///   always rejected, even for `.onion`).
/// - Rejects userinfo (`@`), raw percent-encoded hostnames (`%`), non-ASCII/control host bytes,
///   single-label/internal/reserved domains, and all non-global IPv4/legacy-IPv4/IPv6 addresses.
/// - Accepts valid `.onion` hosts if and only if `allow_onion == true`.
pub fn validate_remote_https_url_with_options(raw: &str, allow_onion: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return None;
    }
    let (scheme, after_scheme) = trimmed.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let raw_authority = after_scheme
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or_default();
    if raw_authority.is_empty() || raw_authority.contains('@') || raw_authority.contains('%') {
        return None;
    }
    if is_single_label_raw_authority(raw_authority) {
        return None;
    }
    let mut parsed = Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port() == Some(0)
    {
        return None;
    }
    let raw_host = parsed.host_str()?.to_ascii_lowercase();
    if raw_host.is_empty() || raw_host.contains('%') {
        return None;
    }
    if !raw_host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'[' | b']'))
    {
        return None;
    }
    let normalized_host = if let Some(stripped) = raw_host.strip_suffix('.') {
        if stripped.is_empty() || stripped.ends_with('.') {
            return None;
        }
        stripped
    } else {
        raw_host.as_str()
    };
    if normalized_host.ends_with(".onion") {
        if !allow_onion || !is_valid_onion_host(normalized_host) {
            return None;
        }
    } else if is_disallowed_remote_host(normalized_host) {
        return None;
    }
    if normalized_host != raw_host {
        let host_owned = normalized_host.to_string();
        parsed.set_host(Some(&host_owned)).ok()?;
    }
    Some(parsed.to_string())
}

fn is_single_label_raw_authority(raw_authority: &str) -> bool {
    if raw_authority.starts_with('[') {
        return false;
    }
    let host_part = raw_authority.split(':').next().unwrap_or_default();
    !host_part.trim_end_matches('.').contains('.')
}

fn is_valid_onion_host(host: &str) -> bool {
    if !host.ends_with(".onion") || host.len() <= 6 || host.starts_with('.') {
        return false;
    }
    host.split('.').all(|label| !label.is_empty())
}

pub(crate) fn is_disallowed_remote_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let bare = bare.strip_suffix('.').unwrap_or(bare);
    if bare.is_empty() {
        return true;
    }

    if let Ok(ip) = bare.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_disallowed_ipv4(v4),
            IpAddr::V6(v6) => is_disallowed_ipv6(v6),
        };
    }

    // Block legacy octal/hex/shortened/integer IPv4 forms (e.g., `0x7f.0.0.1`, `0177.0.0.1`, `2130706433`).
    if let Some(v4) = parse_legacy_ipv4(bare) {
        return is_disallowed_ipv4(v4);
    }

    // Reject single-label hostnames (e.g., `localhost`, `intranet`, `metadata`, `local`, `onion`),
    // leading/trailing/empty labels, and reserved internal/local DNS suffixes.
    if !bare.contains('.')
        || bare.starts_with('.')
        || bare.ends_with('.')
        || bare.split('.').any(|label| label.is_empty())
    {
        return true;
    }
    bare == "localhost"
        || bare == "home.arpa"
        || bare.ends_with(".localhost")
        || bare.ends_with(".local")
        || bare.ends_with(".internal")
        || bare.ends_with(".home.arpa")
}

pub(crate) fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 0 // 0.0.0.0/8 ("this host on this network")
        || a == 10 // 10.0.0.0/8 private
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 RFC 6598 CGNAT
        || a == 127 // 127.0.0.0/8 loopback
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local
        || (a == 172 && (16..=31).contains(&b)) // 172.16.0.0/12 private
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 TEST-NET-1
        || (a == 192 && b == 168) // 192.168.0.0/16 private
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 TEST-NET-3
        || a >= 224 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved + 255.255.255.255 broadcast
}

pub(crate) fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    let seg0 = segs[0];
    let seg1 = segs[1];

    // IPv4-mapped `::ffff:0:0/96`: allow iff the embedded IPv4 is globally routable.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_disallowed_ipv4(v4);
    }

    // 6to4 `2002::/16`: disallow when the embedded IPv4 address is non-global.
    if seg0 == 0x2002 {
        let embedded = Ipv4Addr::from(((seg1 as u32) << 16) | (segs[2] as u32));
        if is_disallowed_ipv4(embedded) {
            return true;
        }
    }

    // Only 2000::/3 is allocated for global unicast. The checks below keep the special-purpose
    // ranges, inside and outside that block, explicit.
    (seg0 & 0xe000) != 0x2000
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // Unique local (fc00::/7)
        || (seg0 & 0xffc0) == 0xfe80 // Link-local (fe80::/10)
        || (seg0 & 0xffc0) == 0xfec0 // Site-local deprecated (fec0::/10)
        || (segs[0..6] == [0, 0, 0, 0, 0, 0]) // Deprecated IPv4-compatible (::/96)
        || (segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0) // IPv4-translated (::ffff:0:0:0/96)
        || (seg0 == 0x0064 && seg1 == 0xff9b && segs[2..6] == [0, 0, 0, 0]) // NAT64 well-known (64:ff9b::/96)
        || (seg0 == 0x0064 && seg1 == 0xff9b && segs[2] == 0x0001) // NAT64 local-use (64:ff9b:1::/48)
        || (seg0 == 0x0100 && seg1 == 0 && segs[2] == 0 && segs[3] == 0) // Discard-only (100::/64)
        || (seg0 == 0x2001 && seg1 == 0x0000) // Teredo (2001::/32)
        || (seg0 == 0x2001 && seg1 == 0x0002 && segs[2] == 0) // Benchmarking (2001:2::/48)
        || (seg0 == 0x2001 && (seg1 & 0xfff0) == 0x0010) // ORCHID (2001:10::/28)
        || (seg0 == 0x2001 && (seg1 & 0xfff0) == 0x0020) // ORCHIDv2 (2001:20::/28)
        || (seg0 == 0x2001 && seg1 == 0x0db8) // Documentation (2001:db8::/32)
        || (seg0 == 0x3fff && (seg1 & 0xf000) == 0) // Documentation (3fff::/20)
}

/// Parses legacy `inet_aton`-style IPv4 literals (octal `0177.0.0.1`, hex `0x7f.0.0.1`,
/// shortened `127.1`, or single 32-bit integer `2130706433`) so SSRF guards block them.
pub(crate) fn parse_legacy_ipv4(host: &str) -> Option<Ipv4Addr> {
    if host.is_empty() || !host.is_ascii() {
        return None;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut values = Vec::with_capacity(parts.len());
    for part in &parts {
        values.push(parse_legacy_ipv4_component(part)?);
    }
    let ip_u32 = match values.as_slice() {
        [a] => *a,
        [a, b] => {
            if *a > 0xFF || *b > 0x00FF_FFFF {
                return None;
            }
            (*a << 24) | *b
        }
        [a, b, c] => {
            if *a > 0xFF || *b > 0xFF || *c > 0xFFFF {
                return None;
            }
            (*a << 24) | (*b << 16) | *c
        }
        [a, b, c, d] => {
            if *a > 0xFF || *b > 0xFF || *c > 0xFF || *d > 0xFF {
                return None;
            }
            (*a << 24) | (*b << 16) | (*c << 8) | *d
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(ip_u32))
}

fn parse_legacy_ipv4_component(part: &str) -> Option<u32> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex_part) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u32::from_str_radix(hex_part, 16).ok();
    }
    if part.starts_with('0') && part.len() > 1 {
        if !part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        return u32::from_str_radix(part, 8).ok();
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u32>().ok()
}

/// Maximum user-configured custom relays matching iOS `NostrRelaySettings.maxCustomRelays`.
pub const MAX_CUSTOM_RELAYS: usize = 8;

/// Error returned when adding a custom relay URL fails validation or policy checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddCustomRelayError {
    Malformed,
    AlreadyPresent,
    LimitReached,
}

/// Infers default relay scheme for bare hostnames (`.onion` -> `"ws"`, clearnet -> `"wss"`).
pub fn default_relay_scheme_for_host(raw: &str) -> &'static str {
    let trimmed = raw.trim();
    let host = trimmed
        .split_once("://")
        .map_or(trimmed, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.');
    if host.to_ascii_lowercase().ends_with(".onion") {
        "ws"
    } else {
        "wss"
    }
}

/// Sans-I/O custom relay list & kind-10050 DM-list opt-in policy (`NostrRelaySettings.swift`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustomRelaySettings {
    custom_relays: Vec<String>,
    publish_custom_relays_in_dm_list: bool,
}

impl CustomRelaySettings {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn custom_relays(&self) -> &[String] {
        &self.custom_relays
    }

    pub fn publish_custom_relays_in_dm_list(&self) -> bool {
        self.publish_custom_relays_in_dm_list
    }

    pub fn set_publish_custom_relays_in_dm_list(&mut self, enabled: bool) {
        self.publish_custom_relays_in_dm_list = enabled;
    }

    /// Normalizes & adds a custom relay, checking duplicates against both custom and built-in
    /// default relays BEFORE enforcing `MAX_CUSTOM_RELAYS (8)`.
    pub fn add_relay(&mut self, raw: &str) -> Result<String, AddCustomRelayError> {
        let scheme = default_relay_scheme_for_host(raw);
        let normalized =
            normalize_relay_url(raw, Some(scheme)).ok_or(AddCustomRelayError::Malformed)?;
        if BUILT_IN_DM_RELAYS.contains(&normalized.as_str())
            || self.custom_relays.contains(&normalized)
        {
            return Err(AddCustomRelayError::AlreadyPresent);
        }
        if self.custom_relays.len() >= MAX_CUSTOM_RELAYS {
            return Err(AddCustomRelayError::LimitReached);
        }
        self.custom_relays.push(normalized.clone());
        Ok(normalized)
    }

    /// Removes a custom relay matching `raw` (applying the same bare-host scheme inference).
    pub fn remove_relay(&mut self, raw: &str) -> bool {
        let scheme = default_relay_scheme_for_host(raw);
        let target =
            normalize_relay_url(raw, Some(scheme)).unwrap_or_else(|| raw.trim().to_owned());
        let before = self.custom_relays.len();
        self.custom_relays.retain(|r| r != &target);
        self.custom_relays.len() != before
    }

    /// Returns the effective DM relay list for kind-10050 publication (`built-in` only unless
    /// `publish_custom_relays_in_dm_list` is explicitly enabled).
    pub fn effective_dm_relays(&self) -> Vec<String> {
        let mut out = default_dm_relays();
        if self.publish_custom_relays_in_dm_list {
            out.extend(self.custom_relays.iter().cloned());
        }
        out
    }

    pub fn reset_for_panic(&mut self) {
        self.custom_relays.clear();
        self.publish_custom_relays_in_dm_list = false;
    }
}
