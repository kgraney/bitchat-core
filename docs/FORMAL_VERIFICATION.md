# Formal Verification & Testing Strategy

Because `bitchat-core` is the single security and protocol authority shared by both iOS and Android, bugs in replay protection, identity binding, wire parsing, group epoch rotation, bridge consent, or routing logic would affect every BitChat client at once.

To defend against both **implementation-level bugs** (integer overflows, out-of-bounds panics, bitmask math errors, downgrade gaps) and **protocol-level flaws** (state-machine races, impersonation paths, routing loops, amplification attacks, bridge leaks), `bitchat-core` pairs a **3-layer formal verification pyramid** with cross-platform golden vectors, negative/fuzz sweeps, multi-language FFI E2E suites, coverage gates, mutation testing, and dependency auditing.

## Contents

- [Why 3 Complementary Layers?](#why-3-complementary-layers)
- [Layer 1: Kani CBMC Proofs (93 Harnesses)](#layer-1-kani-cbmc-proofs-93-harnesses)
- [Layer 2: TLA+ / TLC Model Checking (6 Specs, 32 Invariants)](#layer-2-tla--tlc-model-checking-6-specs-32-invariants)
- [Layer 3: `proptest` Refinement & Differential Oracles (23 Suites)](#layer-3-proptest-refinement--differential-oracles-23-suites)
- [Testing Pyramid & CI Quality Gates](#testing-pyramid--ci-quality-gates)
- [Running Verification Locally](#running-verification-locally)

---

## Why 3 Complementary Layers?

No single formal method catches every bug class efficiently on a practical Rust codebase:

```mermaid
flowchart TD
    L1["Layer 1: Kani CBMC (93 proofs across 4 crates) — Symbolic model checking directly on Rust MIR for panic-freedom, overflow-freedom, security & privacy policies, and exact math/bitmask equivalence"]
    L2["Layer 2: TLA+ / TLC (6 specs, 32 safety invariants) — Exhaustive state-space checking of adversarial concurrency, timing, epoch safety, bridge consent, and protocol safety"]
    L3["Layer 3: Proptest Refinement & Differential Oracles (23 suites, 1,000 CI runs) — Randomized stateful traces binding TLA+ invariants directly to compiled Rust"]
    F0["Foundation: Golden Vectors + Negative/Fuzz Sweeps + Multi-Node E2E + Cross-Language FFI E2E (Python, Swift 6, Kotlin)"]

    L1 --> L2 --> L3 --> F0
```

| Layer | Engine | Bug Classes Eliminated | Local & CI Runner |
|---|---|---|---|
| **Layer 1** | **Kani** (CBMC + CaDiCaL SAT solver) | Signed/unsigned overflow, OOB indexing, circular-bitmap wraparound bugs, CBOR/TLV parser panics, HSTS/policy downgrades, spec-math divergence in production Rust | [`scripts/verify-kani.sh`](../scripts/verify-kani.sh) / [`formal-verification.yml`](../.github/workflows/formal-verification.yml) |
| **Layer 2** | **TLA+ / TLC** (`tla2tools.jar`) | Protocol design holes under arbitrary adversarial interleavings, clock ticks, co-admin rotation races, bridge consent/loop hazards, and topology/reachability flips | [`scripts/verify-tla.sh`](../scripts/verify-tla.sh) / [`formal-verification.yml`](../.github/workflows/formal-verification.yml) |
| **Layer 3** | **`proptest`** refinement & oracles | Drift between TLA+ specs and real Rust code; parser panics; SSRF filter bypasses; GCS false negatives; replay ring vs. `HashSet` drift | [`scripts/verify-formal.sh`](../scripts/verify-formal.sh) / [`formal-verification.yml`](../.github/workflows/formal-verification.yml) |

---

## Layer 1: Kani CBMC Proofs (93 Harnesses)

Kani compiles production Rust MIR (`#[cfg(kani)]`) directly into SAT/SMT constraints solved with CaDiCaL, mathematically proving properties hold for **every** possible input in the symbolic domain rather than sampled test points.

```sh
./scripts/verify-kani.sh
```

### `bitchat-wire` — 24 Proofs ([`crates/bitchat-wire/src/kani_proofs.rs`](../crates/bitchat-wire/src/kani_proofs.rs))

| Proof Harness | Symbolic Domain | Property Proven |
|---|---|---|
| `proof_padding_bucket_stride_invariants` | All `data_size: usize` | `optimal_block_size` is always `>= data_size`, follows the 256-byte bucket stride for `1..=2048`, maps `0 -> 256`, leaves `> 2048` unchanged; `signing_block_size >= data_size`. |
| `proof_padding_pad_unpad_safety` | Arbitrary 8-byte buffers | `pad`/`unpad` round-trips when `target > len`, is a no-op when `target <= len`, and `unpadded_count` never panics and always returns `< len`. |
| `proof_peer_capabilities_canonical_bijection` | All $`2^{64}`$ values of `u64` | Minimal little-endian `encode`/`decode`/`decode_canonical` is an exact bijection ($`\text{len} \le 8`$), and appending a trailing `0x00` byte is always rejected by `decode_canonical`. |
| `proof_tlv_reader_monotonic_and_panic_free` | Arbitrary 0–16 B buffers, 1 B & 2 B lengths, both trailing modes | `TlvReader` strictly advances every step, never exceeds buffer bounds, terminates in bounded steps, and never panics. |
| `proof_expected_frame_length_panic_free_and_version_rules` | Arbitrary 0–40 B buffers | `expected_frame_length` never panics, returns `Incomplete` for `< 22 B`, rejects versions `!= 1, 2`, and ignores `HAS_ROUTE (0x08)` on v1 frames (`SOURCE_ROUTING.md` §1). |
| `proof_decode_limits_overflow_safe_and_consistent` | All 256 `packet_type: u8` | Canonical and `android_compat` caps are positive, `android_compat >= canonical`, deflate ratios match `{32, 1032}`, and `max_frame_bytes > max_payload_bytes` without overflow. |
| `proof_fragment_payload_roundtrip_and_bounds` | All `fragment_id`, `index: u16`, `total: u16`, `original_type: u8`, chunks | Encode succeeds iff `total > 0 && index < total`, output length equals `13 + chunk.len()`, and decode recovers the exact `FragmentPayload`. |
| `proof_sync_type_flags_empty_omitted_and_roundtrip` | All $`2^{64}`$ values of `u64` | Empty `SyncTypeFlags` encodes to `None`; all non-zero bitmasks encode in `1..=8` bytes and round-trip identically. |
| `proof_private_message_rejects_empty_id` | Both `allow_extended` modes + empty wire TLV | Empty `message_id` is unconditionally rejected on both encode and decode. |
| `proof_outbound_fragment_data_size_bounded_and_monotonic` | Arbitrary recipient & route hop counts | Computed fragment chunk size is strictly bounded by `MAX_FRAGMENT_DATA_SIZE` / `FRAGMENT_SIZE_THRESHOLD` and never increases when adding a recipient. |
| `proof_mesh_ping_roundtrip_and_hop_count` | All `nonce: [u8; 8]`, `origin_ttl: u8`, `received_ttl: u8` | 9-byte `MeshPingPayload` round-trips losslessly; `hop_count` succeeds iff `origin_ttl >= received_ttl` with result in `1..=256`. |
| `proof_voice_burst_decode_panic_free_and_adts_header` | Arbitrary 0–16 B buffers + 4 B AAC payload | `VoiceBurstPacket::decode` never panics; `adts_frame_aac_16k_mono` emits canonical 7-byte `0xFF 0xF1` ADTS framing with 8,184 B ceiling. |
| `proof_crew_telemetry_codecs_and_group_tlv_panic_free` | All 15-byte location, 2-byte check-in, and 0–10 B group TLV inputs | Valid decoded Crew locations stay within globe/heading/battery/TTL bounds and round-trip; valid check-ins have status `<= 4` and round-trip; group TLV parser is panic-free. |
| `proof_cashu_cbor_reader_panic_free_and_depth_bounded` | Arbitrary 0–10 B CBOR streams + 17-deep nested array | `CborReader` head/slice parsing never panics or overflows, and nesting depth `>= 16` is unconditionally rejected. |
| `proof_media_magic_bytes_and_filename_safety` | Bounded arbitrary payloads across all allowlisted MIME types | Magic-byte inspection never panics or overflows; `is_safe_media_filename` rejects traversal and separators. |
| `proof_utc_calendar_components_valid_bounds` | All `i64` Unix timestamps | Calendar decomposition stays within valid Gregorian bounds without overflow (negative clamps to 1970, beyond year 9999 clamps to 9999). |
| `proof_vouch_attestation_codec_and_expiry_safety` | All `(timestamp_ms, now_ms): (u64, u64)`, symbolic 32 B keys + arbitrary 0–6 B buffers | `vouch_is_expired` matches exact `i128` 30-day age / 1-hour future-skew bounds with zero overflow; `vouch_signing_preimage` preserves exact 88-byte domain/field layout; `VouchAttestation::decode` is panic-free on short/malformed inputs. |
| `proof_board_wire_urgent_flag_panic_free_and_expiry_bounds` | Arbitrary 0–16 B board TLV streams & all `PostExpiry` variants | `board_wire_urgent_flag` and `BoardWire::decode` never panic or overflow; all finite `PostExpiry` durations stay strictly within `BOARD_MAX_LIFETIME_MS` (7 days). |
| `proof_lora_crc16_and_triband_decode_panic_free` | Arbitrary LoRa chunk frames, KISS bytes, Meshtastic protobufs & Wi-Fi bulk payloads | `lora_crc16_ccitt`, `LoRaChunkFrame::decode`, `KissStreamDecoder`, `meshtastic_decode_from_radio`, and `WiFiBulkOffer`/`Accept::decode` are total, panic-free, and overflow-free. |
| `proof_uwb_handshake_decode_panic_free` | Arbitrary 0–12 B UWB TLV payloads | `UwbHandshakePayload::decode` is total and panic-free while validating version and 16-byte nonce bounds. |
| `proof_outbound_fragment_mtu_header_14_16_and_clamp` | Arbitrary MTU, recipient flag, and route hop counts | `compute_outbound_fragment_data_size_with_mtu` uses exact 14 B (v1) / 16 B (v2) headers, treats `Some(0)` route hops as unrouted v1, and never exceeds `MAX_FRAGMENT_DATA_SIZE`. |
| `proof_group_crew_mode_byte_strict_bool` | All 256 values of `u8` for TLV `0x0B` | `GroupStatePayload` decoding accepts only `0x00`/`0x01` for `crew_mode_enabled` and rejects every non-boolean byte (`2..=255`). |
| `proof_stream_assembler_hard_cap_and_panic_free` | Arbitrary 0–24 B BLE notification prefix buffers and symbolic caps | `inspect_stream_prefix` is total, panic-free, overflow-free, and strictly enforces the 8 MiB stream buffer ceiling and PKCS#7 leading-pad discarding. |
| `proof_short_padding_never_consumes_a_genuine_header` | Arbitrary 0–16 B buffers, pad lengths & frame lengths | `inspect_short_padding` skips only real `01` / `02 02` pad bytes that are present, and never the header of a frame with a present-day timestamp. |

### `bitchat-crypto` — 13 Proofs ([`crates/bitchat-crypto/src/kani_proofs.rs`](../crates/bitchat-crypto/src/kani_proofs.rs))

| Proof Harness | Symbolic Domain | Property Proven |
|---|---|---|
| `proof_replay_window_exact_rfc6479_equivalence` | All $`(n_1, n_2, n_3) \in [0, 2^{64}-1]^3`$ | The 32-word circular replay bitmap in `NoiseCipherState` matches the exact idealized set-based RFC 6479 sliding-window specification with zero replays, zero false evictions, zero OOB accesses, and zero overflows. |
| `proof_replay_window_ring_wraparound_clears_stale_bits` | Symbolic $`\text{base}`$ and $`\text{jump} \in [1, 4096]`$ | Advancing `highest_received_nonce` across word boundaries and modulo-$`2048`$ ring aliases clears stale slots cleanly, accepts $`\text{base} + 2048`$, rejects $`\text{next} - 1024`$, and preserves unseen $`\text{next} - 1023`$. |
| `proof_qr_timestamp_freshness_matches_exact_i128_spec` | All $`2^{192}`$ triples $`(t_{\text{qr}}, t_{\text{now}}, s_{\max}) \in [-2^{63}, 2^{63}-1]^3`$ | `is_qr_timestamp_fresh` matches exact arbitrary-precision $`s_{\max} \ge 0 \land \lvert t_{\text{qr}} - t_{\text{now}} \rvert \le s_{\max}`$ with zero signed overflow. |
| `proof_chacha_nonce_injective_and_zero_prefixed` | All $`(n_1, n_2) \in [0, 2^{64}-1]^2`$ | `make_chacha_nonce` always begins with `[0, 0, 0, 0]` and is strictly injective ($`c_1 = c_2 \iff n_1 = n_2`$). |
| `proof_x25519_blacklist_and_wrong_len_rejection` | Arbitrary non-32 B slices + all 15 blacklisted keys | Every wrong length and all 15 blacklisted X25519 points (14 RFC 7748 low-order/MSB-set points + `[0xFF; 32]`) are rejected in constant time. |
| `proof_group_state_transition_epoch_and_tiebreak_safety` | Symbolic epochs, keys, creator flags, and departed records | `evaluate_group_state_transition` enforces founder pinning, `0 <= delta <= GROUP_MAX_EPOCH_STEP`, lexicographic equal-epoch key tie-break, and departed-group replay blocking. |
| `proof_verification_skew_and_tlv_panic_free` | All $`(t_{\text{now}}, t_{\text{qr}}) \in [-2^{63}, 2^{63}-1]^2`$ + arbitrary 0–16 B TLVs | `qr_timestamp_skew_seconds` matches saturating `i128` absolute difference; verification challenge/response TLV parsers are panic-free and round-trip exact. |
| `proof_channel_ciphertext_bounds_and_commitment_ct` | All `len: usize` + symbolic byte buffers | Rejects any channel ciphertext `< 28` B (`12 B nonce + 16 B tag`); `constant_time_ascii_eq_ignore_case` is reflexive, symmetric, and matches exact ASCII case-insensitive equality. |
| `proof_verification_session_timeout_and_cooldown_bounds` | All `(created_at_ms, now_ms, timeout_ms)` as `u64` | Pending QR verification expiry and the mutual-toast cooldown are overflow-free with exact boundaries. |
| `proof_noise_decrypt_failure_policy_and_collision_tiebreak` | All `CryptoError` variants and state flags | Deferred retries and attacker-controlled errors never clear a live session; the simultaneous-handshake tie-break is antisymmetric and yields when stale. |
| `proof_scrypt_backup_params_memory_and_work_bounds_no_overflow` | Arbitrary `(log_n, r, p)` RFC 7914 parameters | `ScryptBackupParameters::validate` rejects non-positive, non-power-of-two, or DoS-oversized `(N, r, p)` tuples without integer overflow, strictly bounding memory within mobile limits. |
| `proof_cashu_split_amount_conservation_and_powers_of_two` | All 16-bit amounts $`a \in [0, 65\,535]`$ | `cashu_split_amount_stack` emits strictly positive power-of-two denominations in ascending order whose exact sum equals $`a`$. |
| `proof_noise_slot_key_normalization_and_collision_symmetry` | Arbitrary 16-hex / `noise:` / 64-hex peer identifiers | `normalize_noise_slot_key` is idempotent and canonical; simultaneous-handshake collision tie-breaking (`should_yield_handshake_collision`) is strictly antisymmetric across distinct peers. |

### `bitchat-nostr` — 14 Proofs ([`crates/bitchat-nostr/src/kani_proofs.rs`](../crates/bitchat-nostr/src/kani_proofs.rs))

| Proof Harness | Symbolic Domain | Property Proven |
|---|---|---|
| `proof_nip44_calc_padded_length_spec` | All $`L \in \mathbb{N}`$ ($`1 \le L \le 65\,535`$ + out-of-range) | Rejects $`0`$ and $`> 65\,535`$; matches the exact NIP-44 v2 power-of-two chunk formula, bounds $`p(L) \in [32, 65\,536]`$, and monotonicity $`p(L + 1) \ge p(L)`$. |
| `proof_nip44_pad_unpad_roundtrip_and_nonzero_pad_rejection` | Arbitrary 4-byte message + symbolic tampered padding index | `pad`/`unpad` round-trips ($`\text{len} = 34`$), and flipping **any** trailing padding byte to non-zero unconditionally fails `unpad`. |
| `proof_nip13_calculate_difficulty_bounds` | Arbitrary 8-byte ASCII strings | `calculate_difficulty` never panics and never exceeds $`4 \cdot \text{len}`$ bits. |
| `proof_relay_ssrf_ip_filtering_soundness` | All symbolic IPv4 octets + IPv6 private/link-local/mapped ranges | Blocks loopback, RFC 1918, CGNAT, link-local, multicast, unspecified, documentation, ULA, and every other IPv6 address outside `2000::/3`; IPv4-mapped addresses follow the IPv4 policy exactly. |
| `proof_nip44_likely_payload_checks_version_byte_prefix` | Arbitrary version bytes & payload lengths | `is_likely_nip44_v2_payload` accepts only base64 payloads decoding to version byte `0x02` within NIP-44 length ceilings. |
| `proof_nostr_dm_timestamp_and_reconnect_backoff_bounds` | All symbolic timestamps & retry attempt counts | DM timestamp clamping stays within skew window without overflow; relay reconnect backoff is monotonic and strictly bounded. |
| `proof_dm_relay_list_retry_backoff_bounds` | All symbolic `initial`, `max`, `current` delays | `dm_relay_list_retry_step` is overflow-free, monotonically bounded by `max(initial, max)`, and resets cleanly on acceptance. |
| `proof_place_feed_created_at_clamping_exact` | All $`(\text{created\_at}, \text{now}) \in [-2^{63}, 2^{63}-1]^2`$ | `clamp_place_feed_created_at` never exceeds `now + 300 s`, preserves non-future timestamps verbatim, and never overflows. |
| `proof_geohash_bridge_derivation_label_domain_separation` | Symbolic geohash and cell labels | Derivation labels are lowercased, empty input is rejected, and `"bridge\|<cell>"` never equals a base32 geohash label. |
| `proof_relay_reliability_backoff_and_tor_restart_cooldown_bounds` | All `restarts: u32`, `attempt: i32`, `quarantine: u64`, background/alternative flags | `stalled_tor_restart_cooldown_ms` is monotonic and bounded in `[120 s, 1800 s]`; `effective_reconnect_delay_ms` never undercuts quarantine or the 15-min background dead-relay floor. |
| `proof_pow_iteration_budget_bounds_and_monotonicity` | All `difficulty: u32` | `pow_iteration_budget` stays strictly positive, monotonic, and capped at `20_000_000` with zero shift overflow. |
| `proof_relay_directory_hold_elapsed_exact` | All `(since_ms, now_ms, hold_period_ms) ∈ i64^3` | `relay_directory_hold_elapsed` handles negative clocks and setbacks safely, matching exact `i128` elapsed arithmetic. |
| `proof_dm_outbound_policy_invariants` | All `(channel, mode, has_favorite, content_len)` tuples | Geohash DMs always use anonymous legacy `v2:` without inbox lookup; standard NIP-17 peers suppress BitChat controls and enforce the 16 KiB plaintext cap; account peers never auto-upgrade to NIP-44 v2 without prior evidence. |
| `proof_push_refresh_bounds_and_cashu_hint_panic_free` | Arbitrary wall timestamps & 0–16 B preview strings | Push wake-tag refresh intervals are overflow-free and bounded; `contains_cashu_token_hint` never panics on arbitrary ASCII/UTF-8 slices and always flags `"cashuA"` / `"cashuB"` prefixes. |

### `bitchat-protocol` — 42 Proofs ([`crates/bitchat-protocol/src/kani_proofs.rs`](../crates/bitchat-protocol/src/kani_proofs.rs))

| Proof Harness | Symbolic Domain | Property Proven |
|---|---|---|
| `proof_standard_timestamp_skew_exact_spec` | All $`(t_{\text{pkt}}, t_{\text{now}}) \in [0, 2^{64}-1]^2`$ | `is_timestamp_within_standard_skew` matches exact $`\lvert t_{\text{pkt}} - t_{\text{now}} \rvert \le 120\,000`$ with zero overflow. |
| `proof_compute_relay_ttl_never_emits_zero_and_respects_caps` | All 256 `raw_type`, `ttl: u8`, `directed: bool`, `network_size: usize` | Link-local types and `ttl <= 1` never relay; all relayed packets satisfy $`1 \le \text{ttl}' < \text{ttl}`$ and respect dense-network & critical-packet rules. |
| `proof_source_route_packet_gates_exact` | Arbitrary peer IDs, packet type, `ttl`, route flag | `check_source_route_packet_gates` matches the exact conjunction of all packet-level `SOURCE_ROUTING.md` §8 origination gates. |
| `proof_adaptive_relay_probability_bounds` | All $`\text{ttl}' \in [0, 255]`$, $`n \in \mathbb{N}`$ | Probability satisfies $`p(\text{ttl}', n) \in [0.40, 1.0]`$, and $`(\text{ttl}' \ge 4 \lor n \le 10) \implies p = 1.0`$. |
| `proof_gossip_syncable_type_allowlist_exact` | All 256 possible `u8` values | `is_gossip_syncable_type` accepts **only** `{0x01, 0x02, 0x22, 0x23, 0x24, 0x25}` and rejects all security-sensitive and link-local types. |
| `proof_is_addressed_to_peer_never_matches_broadcast` | All `local: [u8; 8]` | A broadcast packet (`recipient_id = 0xFF..FF`) is never treated as addressed directly to any local peer ID (even `[0xFF; 8]`). |
| `proof_select_receipt_transport_respects_nostr_policy` | Arbitrary `PeerReachability` pairs across all 5 transports | When `nostr_allowed == false`, `select_receipt_transport` **never** selects `TransportKind::Nostr`. |
| `proof_select_receipt_transport_priority_order` | Symbolic slice order & `nostr_allowed` | Live Nostr beats stale disconnected BLE when allowed; directly connected secure BLE always beats Nostr regardless of input order. |
| `proof_transport_content_length_bounds` | 255 B vs. 256 B plain, `[bitchat-media:v1:...]`, `[FAVORITED]:...` | Mesh/Courier reject 256 B; Nostr rejects unstructured 256 B plain text while allowing structured media/favorite payloads. |
| `proof_allows_extended_nostr_rejects_unstructured_text` | Arbitrary 20-byte printable ASCII strings | `allows_extended_encoding_over_nostr` accepts only `[bitchat-media:v1:...` (after optional spaces) or `[FAVORITED]:...`. |
| `proof_group_envelope_tlv_parsers_panic_free` | Arbitrary 0–16 B buffers | Group envelope shape and silent-telemetry checks are total, panic-free, and reject undersized buffers. |
| `proof_outbox_backoff_due_and_expiry_invariants` | Symbolic attempts, timestamps, route flags | Mesh/Nostr/handshake backoffs stay within bounds (`nostr >= mesh`), exhausted attempts are never due, Nostr store-and-forward never expires early, and ready mesh always wins DM route selection. |
| `proof_trigram_overlap_symmetry_and_unit_bounds` | Symbolic sorted trigram sets | `trigram_overlap(a, b) == trigram_overlap(b, a)` and result is strictly in $`[0.0, 1.0]`$ (1.0 when either set is empty). |
| `proof_self_similarity_reaches_exact_equivalence` | Bounded symbolic code-point sequences | Early-exit `self_similarity_reaches(seq, 0.85)` matches `self_similarity(seq) >= 0.85` identically. |
| `proof_token_bucket_schedule_capacity_and_rejection_invariants` | Symbolic capacities & admission costs | Tokens never exceed capacity, overdraws are rejected, and rejections leave schedule state completely unchanged. |
| `proof_packet_and_announce_timestamp_bounds_exact` | All `(packet_type, ts, now, allow_hist)` | `validate_packet_timestamp` and `validate_announcement_timestamp` match exact `i128` arithmetic with zero overflow. |
| `proof_private_media_hsts_pin_never_downgrades` | All `(has_session, status, pinned)` | Missing session always yields `NeedsHandshake`; pinned peers **never** return `RequiresLegacyConsent`; `Encrypted` implies live session + proven support. |
| `proof_bridge_outbound_policy_opt_in_and_opt_out_safety` | All $`(\text{en}_{\text{send}}, \text{nb}_{\text{send}}, \text{en}_{\text{now}}, \text{nb}_{\text{now}}) \in \{0,1\}^4`$ | Radio-only captures never publish, and disabling or enabling `nearby_only` immediately blocks queued publications. |
| `proof_carrier_freshness_and_nip40_expiration_exact` | All symbolic kinds, `created_at`, `now_ms`, `max_age`, NIP-40 `exp` | Overflow-free freshness matches exact `i128` spec; expired NIP-40 timestamps and excessive future/past skew are always rejected. |
| `proof_cooldown_ends_even_after_clock_is_set_back` | All `u64` stamps, clock readings & cooldowns | Link-revalidation, rebind and retirement cooldowns end within two cooldown lengths even if the clock is set back. |
| `proof_group_delivery_retry_backoff_bounds` | All `u32` attempt & failure counts | `group_inbox_retry_delay_ms` and `group_key_delivery_retry_delay_ms` are overflow-free, monotonic, and strictly bounded. |
| `proof_private_media_transfer_plan_enforces_size_and_hsts_pin` | All symbolic sizes, fragment caps, policies, fallback flags | Oversized payloads always reject fail-fast; pinned blocks never downgrade even when `allow_legacy_fallback == true`; raw `0x22` requires explicit consent; wire version is `2` whenever `payload_len > 65,535`. |
| `proof_crew_radar_expiry_and_out_of_order_merge` | All symbolic `i64` timestamps, `u16` TTLs, delivery flags | Saturating location/check-in expiry never underflows; expired or strictly older fields are never accepted; `group_initial_delivery_status` matches exact transport rules. |
| `proof_incoming_file_delivery_policy_and_self_echo_exact` | All sender, recipient, RSR and TTL combinations | Directed RSR transfers are never delivered, broadcasts are never marked private, and private transfers are never tracked for gossip sync. |
| `proof_announce_trust_policy_tofu_and_auth_supremacy` | All key-pinning, authentication and signature flags | Noise key pinning, `0x21`-authenticated signing-key supremacy, TOFU pinning, and announce-back planning follow the exact precedence. |
| `proof_carrier_uplink_forged_signature_never_charges_depositor_quota` | All $`2^5`$ uplink admission gate combinations | Depositor quota is charged only after signature verification succeeds. |
| `proof_stealth_mode_and_live_location_epoch_invariants` | All $`2^9`$ `(PrivacyMode, PrivacyUserPreferences)` tuples + `LiveLocationAccessPolicy` transitions | `Stealth` unconditionally enforces Tor, disables persistence/receipts/bridge/clearnet-geocoding/Crew-location/Wi-Fi-bulk/auto-fetch, and arms panic wipe; `Everyday -> Stealth` requires wiping persisted history; revoking live location permanently invalidates captured tokens even if re-enabled later. |
| `proof_feed_author_trust_precedence_and_ordering` | All `(is_verified, voucher_count, is_favorite, include_favorite)` inputs | `resolve_feed_author_trust` follows exact `Verified > Vouched > Favorite > None` precedence with strict total ordering and physical-trust distinction. |
| `proof_remote_media_policy_fail_closed` | All `(is_private, channel, media_kind, is_self, is_trusted, mode)` tuples | Stealth mode, public channels, and `File` attachments NEVER auto-fetch; Geohash DMs ONLY auto-fetch own messages; untrusted Private DM/Group peers never auto-fetch. |
| `proof_live_voice_rate_quota_and_modular_distance` | All `(bytes: usize, started: u64, now: u64, later: u64)` & `(a, b): (u16, u16)` | `live_voice_rate_within_quota` enforces the 384 KiB hard cap, never overflows, handles clock setbacks with 12 KB initial credit, and is monotonic in elapsed time; RFC 1982 modular distance is antisymmetric. |
| `proof_mention_query_utf16_bounds` | Symbolic UTF-16 cursor ranges `(s, e)` | Non-collapsed and out-of-bounds cursors always yield `None`; every valid query satisfies `start_utf16 < end_utf16 <= len` and completes within string bounds. |
| `proof_split_nickname_suffix_partition` | Bounded arbitrary ASCII nicknames | `split_nickname_suffix` never panics, partitions exact concatenation `base + suffix == input`, and emits a suffix only for exact `#` + 4 ASCII hex digits. |
| `proof_board_post_timestamps_and_relay_urgency` | All `(created_at, expires_at, now_ms)` & `(incoming_ttl, network_size)` | Board timestamp validation enforces exact ±1 h skew and 7-day lifetime without overflow; urgent `BoardPost` packets never get less relay TTL than normal `BoardPost` packets and never emit TTL `0`. |
| `proof_device_linking_unlink_blocks_implicit_relink` | Symbolic device link/remove/implicit sequences | Explicitly unlinking the last linked device sets `implicit_relink_blocked` so subsequent implicit-link attempts are rejected until explicit link or panic reset. |
| `proof_disappearing_timer_lattice_and_fail_closed_media_policy` | All `(DisappearingTimer, DisappearingTimer)` pairs + load-state flags | `DisappearingTimer::stricter` forms a commutative, associative, idempotent join-semilattice (`Off < 7d < 24h < Ephemeral`), and `requires_memory_only_media` fails closed whenever loading is in-flight, unavailable, or timer is `Ephemeral`. |
| `proof_triband_stealth_disable_and_lora_admission_ttl_clamp` | All $`2^6`$ capability/mode flags & all 256 packet types / TTLs | `PrivacyMode::Stealth` unconditionally zeroes all Tri-Band capabilities; LoRa admission only accepts allowlisted packet types and clamps relayed TTL strictly to `<= 3`. |
| `proof_cashu_fee_ceiling_and_checkstate_conflict_fail_closed` | Symbolic `(ppk_a, ppk_b)` pairs, HTTP statuses & conflicting NUT-07 states | `cashu_fee_from_total_ppk` computes exact $`\lceil \sum \text{ppk} / 1000 \rceil`$ monotonically without overflow; conflicting checkstate entries for the same `Y` fail closed to `Pending`; only HTTP 400/422 with non-empty detail counts as a definitive rejection. |
| `proof_courier_spray_budget_conservation_and_merge_rules` | Symbolic copy budgets $`L \in [0, 255]`$ & deposit quota states | Binary Spray-and-Wait strictly conserves copy count ($`\lfloor L/2 \rfloor + \lceil L/2 \rceil = L`$), never sprays when $`L \le 1`$, and respects max-copy caps on duplicate merge. |
| `proof_prekey_monotonic_generated_at_and_clock_skew_expiry` | All `(prev_ts, now_ms, last_seen)` `u64` timestamps | Local prekey `generated_at_ms` is strictly monotonic across replenishment/consumption; backward clock skew `> 5 min` fails closed to expire stale prekeys; reset floor clamps to `now + 299 s`. |
| `proof_ble_relay_priority_and_fanout_scheduler_bounds` | Symbolic relay priority tiers, transfer concurrency & fanout link sets | High-priority scheduled BLE relays always precede Normal/Low relays without starvation or overflow, and transfer/fanout bounds hold for all inputs. |
| `proof_action_emote_name_token_blocks_spoof_scalars` | Arbitrary Unicode scalars including BiDi controls, invisibles & whitespace | `is_valid_action_name_token` rejects all BiDi/format/control/whitespace scalars and enforces exact max character length without panicking. |
| `proof_apple_reference_date_conversion_is_total` | All `f64` values, NaN and infinities included | Reading iOS prekey snapshot dates never panics and yields only millisecond values an `f64` holds exactly. |

---

## Layer 2: TLA+ / TLC Model Checking (6 Specs, 32 Invariants)

The TLA+ specifications under [`formal/tla/`](../formal/tla) exhaustively explore every reachable execution state under adversarial peers, link flaps, clock advances, co-admin races, and packet loss.

```sh
./scripts/verify-tla.sh
```

| Specification & Config | Modeled Scenario | Verified Safety Invariants |
|---|---|---|
| [`NoiseSessionLifecycle.tla`](../formal/tla/NoiseSessionLifecycle.tla)<br>([`.cfg`](../formal/tla/NoiseSessionLifecycle.cfg)) | Noise XX establishment against expected peer (`"Bob"`) and impersonator (`"Mallory"`), separate responder rehandshake candidates, scaled session timeout, and RFC 6479 replay window | `InvNoTransportWithoutBoundIdentity`, `InvRehandshakeNeverClobbersActiveSession`, `InvExpiredSessionCannotDecrypt`, `InvNoReplayAccepted`, `InvSeenNoncesConsistent` (5) |
| [`SourceRouting.tla`](../formal/tla/SourceRouting.tla)<br>([`.cfg`](../formal/tla/SourceRouting.cfg)) | 4-node dynamic mesh (`A, B, C, D`) with asymmetric vs. confirmed edges, v1/v2 capability updates, cooldowns, and unicast source-route forwarding | `InvConfirmedEdgesSymmetricAndIrreflexive`, `InvNoRoutingLoops`, `InvOriginationPolicyRespected`, `InvTtlBoundedAndMonotonic`, `InvCurrentHopOnRouteOrRecipient` (5) |
| [`RequestSyncRSR.tla`](../formal/tla/RequestSyncRSR.tla)<br>([`.cfg`](../formal/tla/RequestSyncRSR.cfg)) | Adversarial inbound RSR packets (disallowed types, directed, future-dated, unsolicited), unicast sliding + hard lifetimes, broadcast windows, and per-peer response rate limiting | `InvAcceptedRsrIsStrictlyAuthorized`, `InvUnicastHardLifetimeEnforced`, `InvBroadcastWindowEnforced`, `InvSyncResponseRateLimitBounded` (4) |
| [`MessageRouter.tla`](../formal/tla/MessageRouter.tla)<br>([`.cfg`](../formal/tla/MessageRouter.cfg)) | Tracked outbox across BLE, Nostr, Courier, and BridgeCourier under reachability flips, failover deadlines, failed handoffs, Nostr `OK`s, receipts, and TTL expiry | `InvMonotonicDeliveryState`, `InvNostrOkSuppressesCourierFallback`, `InvNostrOkSuppressesRepublish`, `InvCourierDepositCap`, `InvAttemptsBounded`, `InvNoExpiredMessageRetained`, `InvNoFailoverTimerOnNostr`, `InvAcceptedMessageNeverExpiresAsFailed` (8) |
| [`GroupEpochSafety.tla`](../formal/tla/GroupEpochSafety.tla)<br>([`.cfg`](../formal/tla/GroupEpochSafety.cfg)) | 3 principals (`Founder`, `CoAdmin`, `Member`) under adversarial replay, unauthorized forgeries, member removal/re-invite, and concurrent co-admin rotations | `InvNoForgeViolation`, `InvFounderPinned`, `InvRemovedNeverLearnsExcludedKey`, `InvDepartedEpochNeverRegresses`, `InvTieBreakOrderConsistent` (5) |
| [`CarrierBridgeSafety.tla`](../formal/tla/CarrierBridgeSafety.tla)<br>([`.cfg`](../formal/tla/CarrierBridgeSafety.cfg)) | Multi-gateway BLE mesh island bridged to a Nostr geo-relay with per-node `enabled`/`nearbyOnly` consent, forged carrier injection, and radio-vs-bridge arrival races | `InvOptInConsent`, `InvLoopFreedom`, `InvRebroadcastAtMostOnce`, `InvRadioWinsOverBridge`, `InvNoForgedPoisoning` (5) |

---

## Layer 3: `proptest` Refinement & Differential Oracles (23 Suites)

Layer 3 closes the abstraction gap between TLA+ models and compiled Rust by driving the actual Rust engines with randomized adversarial action sequences (**500 cases/property locally, 1,000 cases/property in CI**) and checking every invariant and differential oracle on every transition:

- **[`crates/bitchat-wire/tests/formal_properties.rs`](../crates/bitchat-wire/tests/formal_properties.rs) (8 suites):**
  - `prop_outer_packet_roundtrip_and_frame_length_exact`
  - `prop_arbitrary_bytes_never_panic_any_wire_decoder`
  - `prop_gcs_filter_has_zero_false_negatives_vs_hashset_oracle`
  - `prop_fragment_split_and_reassemble_in_any_order_is_exact`
  - `prop_private_message_and_noise_payload_roundtrip`
  - `prop_sync_type_flags_empty_omits_tlv_0x04`
  - `prop_fragment_reassembler_sender_scoped_isolation_and_byte_budget`
  - `prop_cashu_entry_points_never_panic_on_unicode`
- **[`crates/bitchat-crypto`](../crates/bitchat-crypto) (4 suites):**
  - [`src/cipher.rs`](../crates/bitchat-crypto/src/cipher.rs): `differential_replay_ring_matches_ideal_hashset_oracle`
  - [`tests/formal_properties.rs`](../crates/bitchat-crypto/tests/formal_properties.rs): `prop_qr_freshness_matches_exact_i128_spec`, `prop_cipher_state_aead_roundtrip_and_tamper_resistance`, `prop_noise_session_refines_tla_lifecycle_invariants`
- **[`crates/bitchat-nostr/tests/formal_properties.rs`](../crates/bitchat-nostr/tests/formal_properties.rs) (6 suites):**
  - `prop_bech32_encode_decode_bijection`
  - `prop_nip44_v2_encrypt_decrypt_roundtrip_and_tamper_rejection`
  - `prop_geohash_bounding_box_always_contains_source_point`
  - `prop_nip13_difficulty_exact_for_arbitrary_hex_ids`
  - `prop_nip13_validate_enforces_committed_target_and_64_hex`
  - `prop_relay_ssrf_blocks_trailing_dot_and_private_ranges`
- **[`crates/bitchat-protocol/tests/formal_refinement.rs`](../crates/bitchat-protocol/tests/formal_refinement.rs) (5 suites):**
  - `prop_source_routing_refines_tla_invariants` (including independent BFS shortest-path oracle)
  - `prop_request_sync_rsr_refines_tla_invariants`
  - `prop_gossip_sync_diff_never_misses_packets`
  - `prop_message_router_refines_tla_invariants`
  - `prop_relay_engine_rejects_any_duplicate_hop_loop`

In addition to those 23 `formal_*` / `replay_oracle_tests` suites executed by [`verify-formal.sh`](../scripts/verify-formal.sh), `cargo test --workspace` runs 8 domain property tests (31 total workspace `proptest` properties): `prop_group_state_transition_refines_tla_invariants` in [`crates/bitchat-crypto/tests/groups_and_crews.rs`](../crates/bitchat-crypto/tests/groups_and_crews.rs), 5 anti-spam similarity/token-bucket properties in [`crates/bitchat-protocol/tests/spam_filter.rs`](../crates/bitchat-protocol/tests/spam_filter.rs), and 2 rich-text tokenizer oracles in [`crates/bitchat-protocol/src/rich_text.rs`](../crates/bitchat-protocol/src/rich_text.rs).

---

## Testing Pyramid & CI Quality Gates

Beyond the 3 formal layers, `bitchat-core` maintains four additional verification tiers:

1. **Cross-Platform Golden Vectors ([`spec/`](../spec)):**
   - [`spec/wire-format-test-vectors.json`](../spec/wire-format-test-vectors.json) — canonical framing, TLV, padding, compression, and packet-ID vectors.
   - [`spec/noise-test-vectors.json`](../spec/noise-test-vectors.json) — official Noise Protocol `XX`/`IK`/`NK`/`X` handshake & transport vectors.
   - [`spec/nostr-fixtures/`](../spec/nostr-fixtures) — frozen legacy Nostr DMs captured from released iOS (`733098bb`) and Android (`b7f0b33d`) builds.
2. **Negative, Truncation & Security Audit Regression Tests:** Prefix-truncation sweeps, zip-bomb ratio enforcement, strict Ed25519 small-order torsion & X25519 low-order/blacklisted key rejection, RFC 6070 PBKDF2-HMAC-SHA256 vectors, Cashu CBOR nesting/overflow limits, forged seal/rumor rejection, wall-clock rollback hardening, and targeted security audit regression suites across every crate (`codec_limits_and_recovery.rs`, `handshake_recovery.rs`, `bitchat-nostr/tests/audit_regressions.rs`, `audit_regressions_features.rs`, `audit_regressions_mesh_text.rs`, and `ffi_surface_coverage.rs`).
3. **Multi-Node E2E Mesh Simulations:** Pure-Rust multi-peer routing, gossip sync, fragmentation, Noise sessions, Groups & Crews, Spam, Bridge/Gateway, and Nostr simulations (`e2e_mesh_scenarios.rs`, `protocol_e2e_simulation.rs`, `noise_security_and_e2e.rs`, `nostr_security_and_e2e.rs`, `groups_and_crews.rs`, `spam_filter.rs`, `remote_media_and_rotation.rs`, `friend_invite_and_media_urls.rs`).
4. **Automated GitHub Actions Workflows:**
   - [`ci.yml`](../.github/workflows/ci.yml) — `rustfmt`, `clippy -D warnings`, dependency-tree invariants, Linux Rust tests, golden-bindings diff check, Python / Kotlin JVM FFI E2E, 5 MiB host release size gate, and `>= 85%` LLVM line-coverage gate (macOS Rust & Swift 6 strict-concurrency CI jobs are commented out for now; run locally on a Mac).
   - [`formal-verification.yml`](../.github/workflows/formal-verification.yml) — Layer 1 Kani CBMC (93 proofs), Layer 2 TLA+/TLC (6 specs, 32 invariants), Layer 3 `proptest` refinement (23 suites, `PROPTEST_CASES=1000`).
   - [`mutation-testing.yml`](../.github/workflows/mutation-testing.yml) — Weekly & manual `cargo-mutants` sweep across all four core crates enforcing per-crate mutation kill-rate floors.
   - [`security-audit.yml`](../.github/workflows/security-audit.yml) — RustSec `cargo audit` on push/PR and weekly schedule.
   - [`release-artifacts.yml`](../.github/workflows/release-artifacts.yml) — Deterministic Android Docker build (enforcing 16 KiB alignment and a 10 MiB per-ABI ceiling) + provenance verification (Apple XCFramework job commented out for now; run `./scripts/build-apple.sh` on macOS).

---

## Running Verification Locally

```sh
./scripts/check-invariants.sh   # Dependency-tree guardrails (zero async / zero C crypto)
./scripts/test-all.sh           # Rust unit/golden/negative/E2E + golden-bindings diff + Python FFI E2E
./scripts/coverage.sh           # LLVM source coverage report (enforces >= 85% line floor)
./scripts/mutants.sh            # Mutation testing via cargo-mutants across core crates
./scripts/verify-formal.sh      # All 3 formal verification layers (Proptest + TLC + Kani)
```
