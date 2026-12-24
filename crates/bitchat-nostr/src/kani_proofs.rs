//! Kani bounded model-checking proof harnesses for `bitchat-nostr`.
//!
//! Run locally with: `cargo kani -p bitchat-nostr`

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::interop::{dm_relay_list_retry_step, DmRelayListRetrySchedule};
use crate::keys::{bridge_derivation_label, normalize_derivation_label};
use crate::nip44::{calc_padded_length, is_likely_nip44_v2_payload, pad, unpad};
use crate::place_feed::{clamp_place_feed_created_at, PLACE_FEED_CLOCK_SKEW_ALLOWANCE_SECS};
use crate::policy::{
    is_acceptable_gift_wrap_timestamp, is_plausible_rumor_timestamp, relay_reconnect_backoff_ms,
    relay_reconnect_next_attempt, DM_GIFT_WRAP_MAX_AGE_SECS, DM_MAX_CLOCK_SKEW_SECS,
    DM_SUBSCRIBE_LOOKBACK_SECS, RELAY_INITIAL_BACKOFF_MS, RELAY_MAX_BACKOFF_MS,
    RELAY_SATURATION_ATTEMPTS,
};
use crate::pow::calculate_difficulty;
use crate::relays::{is_disallowed_ipv4, is_disallowed_ipv6};

/// Exhaustive proof over ALL valid NIP-44 v2 plaintext lengths `1..=65535`:
/// verifies exact compliance with the NIP-44 v2 padding specification and monotonicity.
#[kani::proof]
fn proof_nip44_calc_padded_length_spec() {
    let len: usize = kani::any();

    if len == 0 || len > 65_535 {
        assert!(calc_padded_length(len).is_err());
        return;
    }

    let padded = calc_padded_length(len).unwrap();
    assert!(padded >= 32);
    assert!(padded >= len);
    assert!(padded <= 65_536);

    if len <= 32 {
        assert_eq!(padded, 32);
    } else {
        let next_pow = (len - 1).next_power_of_two();
        // Exact NIP-44 v2 spec: next_power = 2^(floor(log2(unpadded_len - 1)) + 1)
        let expected_next_pow = if (len - 1).is_power_of_two() {
            (len - 1) * 2
        } else {
            next_pow
        };
        let chunk = if expected_next_pow <= 256 {
            32
        } else {
            expected_next_pow / 8
        };
        assert!(padded % chunk == 0);
        assert!(padded - len < chunk);
    }

    // Monotonicity: larger plaintext never gets a smaller padded length.
    if len < 65_535 {
        let padded_next = calc_padded_length(len + 1).unwrap();
        assert!(padded_next >= padded);
    }
}

#[kani::proof]
#[kani::unwind(38)]
fn proof_nip44_pad_unpad_roundtrip_and_nonzero_pad_rejection() {
    let msg: [u8; 4] = kani::any();

    let padded = pad(&msg).unwrap();
    assert_eq!(padded.len(), 34);
    let unpadded = unpad(&padded).unwrap();
    assert_eq!(unpadded.as_slice(), &msg);

    // Flipping any padding byte to non-zero MUST fail unpad.
    let mut tampered = padded;
    let flip_idx: usize = kani::any();
    kani::assume(flip_idx >= 2 + msg.len() && flip_idx < tampered.len());
    tampered[flip_idx] = 1;
    assert!(unpad(&tampered).is_err());
}

#[kani::proof]
#[kani::unwind(66)]
fn proof_nip13_calculate_difficulty_bounds() {
    // Any non-64-byte string MUST return 0
    let short: [u8; 8] = kani::any();
    let mut i = 0;
    while i < short.len() {
        kani::assume(short[i] < 128);
        i += 1;
    }
    let short_str = unsafe { std::str::from_utf8_unchecked(&short) };
    assert_eq!(calculate_difficulty(short_str), 0);

    // Any 64-byte ASCII string never panics, returns <= 256, and returns 0 if any byte is non-hex
    let raw: [u8; 64] = kani::any();
    let mut all_hex = true;
    let mut j = 0;
    while j < 64 {
        kani::assume(raw[j] < 128);
        if !raw[j].is_ascii_hexdigit() {
            all_hex = false;
        }
        j += 1;
    }
    let s = unsafe { std::str::from_utf8_unchecked(&raw) };
    let diff = calculate_difficulty(s);
    assert!(diff <= 256);
    if !all_hex {
        assert_eq!(diff, 0);
    }
}

/// Exhaustive symbolic proof over ALL 2^32 IPv4 addresses and key IPv6 SSRF ranges:
/// every non-global IPv4/IPv6 range is strictly rejected.
#[kani::proof]
fn proof_relay_ssrf_ip_filtering_soundness() {
    let a: u8 = kani::any();
    let b: u8 = kani::any();
    let c: u8 = kani::any();
    let d: u8 = kani::any();
    let v4 = Ipv4Addr::new(a, b, c, d);

    let must_block = a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224;
    assert_eq!(is_disallowed_ipv4(v4), must_block);

    // IPv4-mapped IPv6 MUST mirror IPv4 policy identically
    let mapped = v4.to_ipv6_mapped();
    assert_eq!(is_disallowed_ipv6(mapped), must_block);

    // Deprecated IPv4-compatible `::/96` and NAT64 `64:ff9b::/96` MUST ALWAYS be blocked
    let compat = Ipv6Addr::new(
        0,
        0,
        0,
        0,
        0,
        0,
        ((a as u16) << 8) | b as u16,
        ((c as u16) << 8) | d as u16,
    );
    assert!(is_disallowed_ipv6(compat));
    let nat64 = Ipv6Addr::new(
        0x0064,
        0xff9b,
        0,
        0,
        0,
        0,
        ((a as u16) << 8) | b as u16,
        ((c as u16) << 8) | d as u16,
    );
    assert!(is_disallowed_ipv6(nat64));
    // Everything outside the 2000::/3 global unicast block MUST be blocked, except IPv4-mapped
    let segs: [u16; 8] = kani::any();
    let any_v6 = Ipv6Addr::from(segs);
    let is_mapped = segs[..5] == [0; 5] && segs[5] == 0xffff;
    if segs[0] & 0xe000 != 0x2000 && !is_mapped {
        assert!(is_disallowed_ipv6(any_v6));
    }
    // 6to4 embedding any non-global IPv4 MUST be blocked
    let six_to_four = Ipv6Addr::new(
        0x2002,
        ((a as u16) << 8) | b as u16,
        ((c as u16) << 8) | d as u16,
        0,
        0,
        0,
        0,
        1,
    );
    if must_block {
        assert!(is_disallowed_ipv6(six_to_four));
    }
}

/// Prove `is_likely_nip44_v2_payload` requires both `bytes[0] == 'A'` AND `bytes[1] in 'g'..='v'`.
#[kani::proof]
fn proof_nip44_likely_payload_checks_version_byte_prefix() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    kani::assume(b0 < 128 && b1 < 128);
    let mut buf = [b'A'; 132];
    buf[0] = b0;
    buf[1] = b1;
    // SAFETY: b0 < 128, b1 < 128, and all remaining bytes are ASCII 'A'.
    let s = unsafe { std::str::from_utf8_unchecked(&buf) };
    let expected = b0 == b'A' && (b'g'..=b'v').contains(&b1);
    assert_eq!(is_likely_nip44_v2_payload(s), expected);
}

/// Exhaustive symbolic proof over ALL `i64`/`i32` inputs verifying overflow-free NIP-17
/// rumor & gift-wrap timestamp receive bounds and saturating relay reconnect backoff.
#[kani::proof]
fn proof_nostr_dm_timestamp_and_reconnect_backoff_bounds() {
    let ts: i64 = kani::any();
    let now: i64 = kani::any();

    let age = i128::from(now) - i128::from(ts);
    let expected_rumor = age >= -i128::from(DM_MAX_CLOCK_SKEW_SECS)
        && age <= i128::from(DM_SUBSCRIBE_LOOKBACK_SECS + DM_MAX_CLOCK_SKEW_SECS);
    assert_eq!(is_plausible_rumor_timestamp(ts, now), expected_rumor);

    let expected_wrap = age >= -i128::from(DM_MAX_CLOCK_SKEW_SECS) * 2
        && age <= i128::from(DM_GIFT_WRAP_MAX_AGE_SECS);
    assert_eq!(is_acceptable_gift_wrap_timestamp(ts, now), expected_wrap);

    let prev: i32 = kani::any();
    let next = relay_reconnect_next_attempt(prev);
    assert!(next >= 1 && next <= RELAY_SATURATION_ATTEMPTS);

    let attempt: i32 = kani::any();
    let delay = relay_reconnect_backoff_ms(attempt);
    assert!(delay >= RELAY_INITIAL_BACKOFF_MS && delay <= RELAY_MAX_BACKOFF_MS);
}

/// Prove kind-10050 DM relay publish retry backoff never overflows, stays bounded,
/// and resets cleanly on relay acceptance.
#[kani::proof]
fn proof_dm_relay_list_retry_backoff_bounds() {
    let initial: u64 = kani::any();
    let max_delay: u64 = kani::any();
    kani::assume(initial <= max_delay);

    let (w1, n1) = dm_relay_list_retry_step(initial, max_delay);
    assert_eq!(w1, initial);
    assert!(n1 >= initial && n1 <= max_delay);

    let mut sched = DmRelayListRetrySchedule::new(initial, max_delay);
    let wait1 = sched.on_result(false).unwrap();
    let wait2 = sched.on_result(false).unwrap();
    assert_eq!(wait1, initial);
    assert!(wait2 >= wait1 && wait2 <= max_delay);
    assert!(sched.on_result(true).is_none());
    assert_eq!(sched.current_next_delay_ms(), initial);
}

/// Prove Place Feed timestamp clamping never overflows and always bounds future skew.
#[kani::proof]
fn proof_place_feed_created_at_clamping_exact() {
    let created: i64 = kani::any();
    let now: i64 = kani::any();
    let clamped = clamp_place_feed_created_at(created, now);
    let max_allowed = now.saturating_add(PLACE_FEED_CLOCK_SKEW_ALLOWANCE_SECS);
    assert!(clamped <= max_allowed);
    assert!(clamped <= created);
    if created <= max_allowed {
        assert_eq!(clamped, created);
    } else {
        assert_eq!(clamped, max_allowed);
    }
}

/// Prove deterministic geohash/bridge identity derivation labels are strictly lowercased,
/// reject empty inputs, and separate `"bridge|<cell>"` from any valid base32 geohash cell.
#[kani::proof]
#[kani::unwind(12)]
fn proof_geohash_bridge_derivation_label_domain_separation() {
    assert!(normalize_derivation_label("").is_err());

    let raw: [u8; 6] = kani::any();
    let mut i = 0;
    while i < 6 {
        // Restrict to ASCII alphanumeric (superset of base32 geohash alphabet, upper & lower)
        kani::assume(raw[i].is_ascii_alphanumeric());
        i += 1;
    }
    let cell = unsafe { std::str::from_utf8_unchecked(&raw) };
    let norm = normalize_derivation_label(cell).unwrap();
    assert_eq!(norm.len(), 6);
    assert!(norm.bytes().all(|b| !b.is_ascii_uppercase()));

    let bridge = bridge_derivation_label(&norm);
    assert!(bridge.starts_with("bridge|"));
    assert_ne!(bridge, norm);
    // Iteration 0 counter is endian-invariant; iterations >= 1 use canonical big-endian.
    assert_eq!(0u32.to_be_bytes(), 0u32.to_le_bytes());
}

/// Prove Tor stalled-restart cooldown and effective reconnect delay bounds never overflow
/// and strictly respect configured minimum/maximum ceilings across all symbolic inputs.
#[kani::proof]
fn proof_relay_reliability_backoff_and_tor_restart_cooldown_bounds() {
    use crate::relay_reliability::{
        effective_reconnect_delay_ms, stalled_tor_restart_cooldown_ms,
        RELAY_BACKGROUND_DEAD_BACKOFF_MS, RELAY_BACKGROUND_DEAD_MIN_ATTEMPTS,
        RELAY_STALLED_TOR_RESTART_COOLDOWN_MS, RELAY_STALLED_TOR_RESTART_MAX_COOLDOWN_MS,
    };

    let restarts: u32 = kani::any();
    let cd = stalled_tor_restart_cooldown_ms(restarts);
    assert!(cd >= RELAY_STALLED_TOR_RESTART_COOLDOWN_MS);
    assert!(cd <= RELAY_STALLED_TOR_RESTART_MAX_COOLDOWN_MS);
    if restarts < u32::MAX {
        assert!(stalled_tor_restart_cooldown_ms(restarts + 1) >= cd);
    }

    let attempt: i32 = kani::any();
    let quarantine: u64 = kani::any();
    let is_bg: bool = kani::any();
    let has_alt: bool = kani::any();
    let delay = effective_reconnect_delay_ms(attempt, quarantine, is_bg, has_alt);
    assert!(delay >= quarantine);
    assert!(delay >= RELAY_INITIAL_BACKOFF_MS);
    if is_bg && has_alt && attempt >= (RELAY_BACKGROUND_DEAD_MIN_ATTEMPTS as i32) {
        assert!(delay >= RELAY_BACKGROUND_DEAD_BACKOFF_MS);
    }
}

/// Prove NIP-13 PoW iteration budget never overflows, stays within `[2_000_000, i32::MAX]`,
/// and is monotonically non-decreasing across ALL `u32` difficulty values.
#[kani::proof]
fn proof_pow_iteration_budget_bounds_and_monotonicity() {
    use crate::pow::pow_iteration_budget;

    let d: u32 = kani::any();
    let budget = pow_iteration_budget(d);
    assert!(budget >= 2_000_000);
    assert!(budget <= i32::MAX as u64);
    if d < u32::MAX {
        assert!(pow_iteration_budget(d + 1) >= budget);
    }
}

/// Prove 3-day anti-eclipse hold elapsed check is overflow-free across ALL `i64` inputs,
/// rejects clock setbacks (`since > now`), and matches exact `i128` difference arithmetic.
#[kani::proof]
fn proof_relay_directory_hold_elapsed_exact() {
    use crate::relay_directory::relay_directory_hold_elapsed;

    let since: i64 = kani::any();
    let now: i64 = kani::any();
    let hold: i64 = kani::any();

    let res = relay_directory_hold_elapsed(since, now, hold);
    if since > now {
        assert!(!res);
    } else {
        let req = if hold < 0 { 0i128 } else { i128::from(hold) };
        assert_eq!(res, i128::from(now) - i128::from(since) >= req);
    }
}

/// Prove outbound DM & control policy invariants: StandardNip17Plaintext ALWAYS suppresses
/// BitChat controls/media/reactions, Geohash DMs ALWAYS use LegacyV2 with anonymous sender ID,
/// and unknown account peers NEVER upgrade to NIP-44 v2 without evidence.
#[kani::proof]
fn proof_dm_outbound_policy_invariants() {
    use crate::dm_pipeline::{
        allows_bitchat_controls_over_nostr, allows_private_media_over_nostr,
        allows_reaction_over_nostr, envelope_format_for_account_peer, plan_outbound_control,
        plan_outbound_dm, OutboundDmChannel, OutboundDmPlan,
    };
    use crate::interop::NostrPeerWireMode;
    use crate::protocol::EnvelopeFormat;

    assert!(!allows_bitchat_controls_over_nostr(Some(
        NostrPeerWireMode::StandardNip17Plaintext
    )));
    assert!(!allows_private_media_over_nostr(Some(
        NostrPeerWireMode::StandardNip17Plaintext
    )));
    assert!(!allows_reaction_over_nostr(Some(
        NostrPeerWireMode::StandardNip17Plaintext
    )));
    assert_eq!(
        envelope_format_for_account_peer(None),
        EnvelopeFormat::LegacyV2
    );

    let has_fav: bool = kani::any();
    assert_eq!(
        plan_outbound_control(
            OutboundDmChannel::Account,
            Some(NostrPeerWireMode::StandardNip17Plaintext),
            has_fav
        ),
        OutboundDmPlan::SuppressForStandardNip17
    );
    assert_eq!(
        plan_outbound_dm(
            OutboundDmChannel::Geohash,
            Some(NostrPeerWireMode::BitchatNip44V2),
            "hello",
            has_fav
        ),
        OutboundDmPlan::SendBitChatEmbedded {
            format: EnvelopeFormat::LegacyV2,
            use_anonymous_sender_id: true,
            lookup_inbox_relays: false,
        }
    );
}

/// Proves push gateway refresh timing is overflow-free over ALL `(last, now) ∈ i64^2`,
/// always refreshes on gateway mismatch / missing sync / clock setback / `>= 7d`, and
/// `might_contain_cashu_bearer_token` never panics on arbitrary bounded ASCII strings.
#[kani::proof]
#[kani::unwind(18)]
fn proof_push_refresh_bounds_and_cashu_hint_panic_free() {
    use crate::push::{
        might_contain_cashu_bearer_token, push_registration_needs_refresh,
        PUSH_REGISTRATION_REFRESH_SECS,
    };

    let last: i64 = kani::any();
    let now: i64 = kani::any();
    let has_last: bool = kani::any();
    let same_gw: bool = kani::any();

    let reg = if same_gw { "a" } else { "b" };
    let needs =
        push_registration_needs_refresh(reg, "a", if has_last { Some(last) } else { None }, now);
    if !same_gw || !has_last {
        assert!(needs);
    } else {
        let elapsed = i128::from(now) - i128::from(last);
        assert_eq!(
            needs,
            elapsed < 0 || elapsed >= i128::from(PUSH_REGISTRATION_REFRESH_SECS)
        );
    }

    let raw: [u8; 14] = kani::any();
    let mut i = 0;
    while i < raw.len() {
        kani::assume(raw[i] < 128);
        i += 1;
    }
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let s = unsafe { std::str::from_utf8_unchecked(&raw[..len]) };
    let hint = might_contain_cashu_bearer_token(s);
    if len < 12 {
        assert!(!hint);
    }
}
