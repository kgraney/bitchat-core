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
/// Rules matching `bitchat-ios` `NostrRelayURL.swift`:
/// - Trims whitespace; rejects empty or >1024-char inputs
/// - `wss://` / `https://` -> `wss://` (strips default port 443)
/// - `ws://` / `http://` -> `ws://` ONLY for `.onion` hosts (strips default port 80);
///   rejects cleartext WebSockets on the public internet
/// - Rejects credentials (userinfo), query strings, percent-encoded hostnames,
///   and disallowed local/private/link-local/loopback hosts
/// - Lowercases host, removes trailing lone `/` path and `#fragment`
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

    let mut parsed = Url::parse(&candidate).ok()?;
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.query().is_some() {
        return None;
    }

    let host_str = parsed.host_str()?.to_ascii_lowercase();
    if host_str.is_empty() || host_str.contains('%') || is_disallowed_remote_host(&host_str) {
        return None;
    }

    let is_onion = host_str.ends_with(".onion");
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

fn is_disallowed_remote_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare == "localhost" || bare.ends_with(".localhost") || bare.ends_with(".local") {
        return true;
    }
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_disallowed_ipv4(v4),
            IpAddr::V6(v6) => is_disallowed_ipv6(v6),
        };
    }
    false
}

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT
}

fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // Unique local (fc00::/7)
        || (seg0 & 0xffc0) == 0xfe80 // Link-local (fe80::/10)
        || ip.to_ipv4_mapped().is_some_and(is_disallowed_ipv4)
}
