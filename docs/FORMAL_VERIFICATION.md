# Formal Verification & Testing Strategy

Because `bitchat-core` is the single security and protocol authority shared by both iOS and Android, bugs in replay protection, identity binding, wire parsing, or routing logic would affect every BitChat client at once.

To defend against both **implementation-level bugs** (integer overflows, out-of-bounds panics, bitmask math errors) and **protocol-level flaws** (state-machine races, impersonation paths, routing loops, amplification attacks), `bitchat-core` pairs a **3-layer formal verification pyramid** with cross-platform golden vectors, negative/fuzz sweeps, multi-language FFI E2E suites, coverage gates, and dependency auditing.

## Contents

- [Why 3 Complementary Layers?](#why-3-complementary-layers)
- [Layer 1: Kani CBMC Proofs (20 Harnesses)](#layer-1-kani-cbmc-proofs-20-harnesses)
- [Layer 2: TLA+ / TLC Model Checking (4 Specs, 19 Invariants)](#layer-2-tla--tlc-model-checking-4-specs-19-invariants)
- [Layer 3: `proptest` Refinement & Differential Oracles (18 Suites)](#layer-3-proptest-refinement--differential-oracles-18-suites)
- [Testing Pyramid & CI Quality Gates](#testing-pyramid--ci-quality-gates)
- [Running Verification Locally](#running-verification-locally)

---

## Why 3 Complementary Layers?

No single formal method catches every bug class efficiently on a practical Rust codebase:

```mermaid
flowchart TD
    L1["Layer 1: Kani CBMC (20 proofs across 4 crates) — Symbolic model checking directly on Rust MIR for panic-freedom, overflow-freedom, and exact math/bitmask equivalence"]
    L2["Layer 2: TLA+ / TLC (4 specs, 19 safety invariants) — Exhaustive state-space checking of adversarial concurrency, timing, lifecycle, and protocol safety"]
    L3["Layer 3: Proptest Refinement & Differential Oracles (18 suites, 1,000 CI runs) — Randomized stateful traces binding TLA+ invariants directly to compiled Rust"]
    F0["Foundation: Golden Vectors + Negative/Fuzz Sweeps + Multi-Node E2E + Cross-Language FFI E2E (Python, Swift 6, Kotlin)"]

    L1 --> L2 --> L3 --> F0
```

| Layer | Engine | Bug Classes Eliminated | Local & CI Runner |
|---|---|---|---|
| **Layer 1** | **Kani** (CBMC + CaDiCaL SAT solver) | Signed/unsigned overflow, OOB indexing, circular-bitmap wraparound bugs, spec-math divergence in production Rust | [`scripts/verify-kani.sh`](../scripts/verify-kani.sh) / [`formal-verification.yml`](../.github/workflows/formal-verification.yml) |
| **Layer 2** | **TLA+ / TLC** (`tla2tools.jar`) | Protocol design holes under arbitrary adversarial interleavings, clock ticks, and topology/reachability flips | [`scripts/verify-tla.sh`](../scripts/verify-tla.sh) / [`formal-verification.yml`](../.github/workflows/formal-verification.yml) |
| **Layer 3** | **`proptest`** refinement & oracles | Drift between TLA+ specs and real Rust code; parser panics; GCS false negatives; replay ring vs. `HashSet` drift | [`scripts/verify-formal.sh`](../scripts/verify-formal.sh) / [`formal-verification.yml`](../.github/workflows/formal-verification.yml) |

---

## Layer 1: Kani CBMC Proofs (20 Harnesses)

Kani compiles production Rust MIR (`#[cfg(kani)]`) directly into SAT/SMT constraints solved with CaDiCaL, mathematically proving properties hold for **every** possible input in the symbolic domain rather than sampled test points.

```sh
./scripts/verify-kani.sh
```

### `bitchat-wire` — 7 Proofs ([`crates/bitchat-wire/src/kani_proofs.rs`](../crates/bitchat-wire/src/kani_proofs.rs))

| Proof Harness | Symbolic Domain | Property Proven |
|---|---|---|
| `proof_padding_bucket_stride_invariants` | All `data_size: usize` | `optimal_block_size` is always `>= data_size`, follows the 256-byte bucket stride for `1..=2048`, maps `0 -> 256`, leaves `> 2048` unchanged; `signing_block_size >= data_size`. |
| `proof_padding_pad_unpad_safety` | Arbitrary 8-byte buffers | `pad`/`unpad` round-trips when `target > len`, is a no-op when `target <= len`, and `unpadded_count` never panics and always returns `< len`. |
| `proof_peer_capabilities_canonical_bijection` | All $`2^{64}`$ values of `u64` | Minimal little-endian `encode`/`decode`/`decode_canonical` is an exact bijection ($`\text{len} \le 8`$), and appending a trailing `0x00` byte is always rejected by `decode_canonical`. |
| `proof_tlv_reader_monotonic_and_panic_free` | Arbitrary 0–16 B buffers, 1 B & 2 B length widths, both trailing modes | `TlvReader` strictly advances every step, never exceeds buffer bounds, terminates in bounded steps, and never panics. |
| `proof_expected_frame_length_panic_free_and_version_rules` | Arbitrary 0–40 B buffers | `expected_frame_length` never panics, returns `Incomplete` for `< 22 B`, returns `Invalid` for versions `!= 1, 2`, and ignores `HAS_ROUTE (0x08)` on v1 frames (`SOURCE_ROUTING.md` §1). |
| `proof_decode_limits_overflow_safe_and_consistent` | All 256 `packet_type: u8` | Canonical and `android_compat` caps are positive, `android_compat >= canonical`, deflate ratios match `{32, 1032}`, and `max_frame_bytes > max_payload_bytes` without overflow. |
| `proof_fragment_payload_roundtrip_and_bounds` | All `fragment_id`, `index: u16`, `total: u16`, `original_type: u8`, chunks | Encode succeeds iff `total > 0 && index < total`, output length equals `13 + chunk.len()`, and decode recovers the exact `FragmentPayload`. |

### `bitchat-crypto` — 4 Proofs ([`crates/bitchat-crypto/src/kani_proofs.rs`](../crates/bitchat-crypto/src/kani_proofs.rs))

| Proof Harness | Symbolic Domain | Property Proven |
|---|---|---|
| `proof_replay_window_exact_rfc6479_equivalence` | All $`(n_1, n_2, n_3) \in [0, 2^{64}-1]^3`$ | The 32-word circular replay bitmap in `NoiseCipherState` matches the exact idealized set-based RFC 6479 sliding-window specification with zero replays, zero false evictions, zero OOB accesses, and zero overflows. |
| `proof_replay_window_ring_wraparound_clears_stale_bits` | Symbolic $`\text{base}`$ and $`\text{jump} \in [1, 4096]`$ | Advancing `highest_received_nonce` across word boundaries and modulo-$`2048`$ ring aliases clears stale slots cleanly, accepts $`\text{base} + 2048`$, rejects $`\text{next} - 1024`$, and preserves unseen $`\text{next} - 1023`$. |
| `proof_qr_timestamp_freshness_matches_exact_i128_spec` | All $`2^{192}`$ triples $`(t_{\text{qr}}, t_{\text{now}}, s_{\max}) \in [-2^{63}, 2^{63}-1]^3`$ | `is_qr_timestamp_fresh` matches exact arbitrary-precision $`s_{\max} \ge 0 \land \lvert t_{\text{qr}} - t_{\text{now}} \rvert \le s_{\max}`$ with zero signed overflow. |
| `proof_chacha_nonce_injective_and_zero_prefixed` | All $`(n_1, n_2) \in [0, 2^{64}-1]^2`$ | `make_chacha_nonce` always begins with `[0, 0, 0, 0]` and is strictly injective ($`c_1 = c_2 \iff n_1 = n_2`$). |

### `bitchat-nostr` — 3 Proofs ([`crates/bitchat-nostr/src/kani_proofs.rs`](../crates/bitchat-nostr/src/kani_proofs.rs))

| Proof Harness | Symbolic Domain | Property Proven |
|---|---|---|
| `proof_nip44_calc_padded_length_spec` | All $`L \in \mathbb{N}`$ ($`1 \le L \le 65\,535`$ + out-of-range) | Rejects $`0`$ and $`> 65\,535`$; matches the exact NIP-44 v2 power-of-two chunk formula, bounds $`p(L) \in [32, 65\,536]`$, and monotonicity $`p(L + 1) \ge p(L)`$. |
| `proof_nip44_pad_unpad_roundtrip_and_nonzero_pad_rejection` | Arbitrary 4-byte message + symbolic tampered padding index | `pad`/`unpad` round-trips ($`\text{len} = 34`$), and flipping **any** trailing padding byte to non-zero unconditionally fails `unpad`. |
| `proof_nip13_calculate_difficulty_bounds` | Arbitrary 8-byte ASCII strings | `calculate_difficulty` never panics and never exceeds $`4 \cdot \text{len}`$ bits. |

### `bitchat-protocol` — 6 Proofs ([`crates/bitchat-protocol/src/kani_proofs.rs`](../crates/bitchat-protocol/src/kani_proofs.rs))

| Proof Harness | Symbolic Domain | Property Proven |
|---|---|---|
| `proof_standard_timestamp_skew_exact_spec` | All $`(t_{\text{pkt}}, t_{\text{now}}) \in [0, 2^{64}-1]^2`$ | `is_timestamp_within_standard_skew` matches exact $`\lvert t_{\text{pkt}} - t_{\text{now}} \rvert \le 120\,000`$ with zero overflow. |
| `proof_adaptive_relay_probability_bounds` | All $`\text{ttl}' \in [0, 255]`$, $`n \in \mathbb{N}`$ | Probability satisfies $`p(\text{ttl}', n) \in [0.40, 1.0]`$, and $`(\text{ttl}' \ge 4 \lor n \le 10) \implies p = 1.0`$. |
| `proof_gossip_syncable_type_allowlist_exact` | All 256 possible `u8` values | `is_gossip_syncable_type` accepts **only** `{0x01, 0x02, 0x22, 0x23, 0x24, 0x25}` and explicitly rejects `Leave`, `NoiseHandshake`, `NoiseEncrypted`, `Fragment`, `RequestSync`, `AnnounceV2`, and `VoiceFrame`. |
| `proof_is_addressed_to_peer_never_matches_broadcast` | All `local: [u8; 8]` | A broadcast packet (`recipient_id = 0xFF..FF`) is never treated as addressed directly to any local peer ID (even `[0xFF; 8]`). |
| `proof_select_receipt_transport_respects_nostr_policy` | Arbitrary pairs of `PeerReachability` across all 5 transports | When `nostr_allowed == false`, `select_receipt_transport` **never** selects `TransportKind::Nostr`. |
| `proof_transport_content_length_bounds` | Boundary lengths (255 B vs. 256 B) | `BleMesh` and `Courier` accept 255 B and reject 256 B; `Nostr` accepts 256 B (up to 16,000 B). |

---

## Layer 2: TLA+ / TLC Model Checking (4 Specs, 19 Invariants)

The TLA+ specifications under [`formal/tla/`](../formal/tla) exhaustively explore every reachable execution state under adversarial peers, link flaps, clock advances, and packet loss.

```sh
./scripts/verify-tla.sh
```

| Specification & Config | Modeled Scenario | Verified Safety Invariants |
|---|---|---|
| [`NoiseSessionLifecycle.tla`](../formal/tla/NoiseSessionLifecycle.tla)<br>([`.cfg`](../formal/tla/NoiseSessionLifecycle.cfg)) | Noise XX establishment against expected peer (`"Bob"`) and impersonator (`"Mallory"`), separate responder rehandshake candidates, scaled session timeout, and RFC 6479 replay window | `InvNoTransportWithoutBoundIdentity`, `InvRehandshakeNeverClobbersActiveSession`, `InvExpiredSessionCannotDecrypt`, `InvNoReplayAccepted`, `InvSeenNoncesConsistent` |
| [`SourceRouting.tla`](../formal/tla/SourceRouting.tla)<br>([`.cfg`](../formal/tla/SourceRouting.cfg)) | 4-node dynamic mesh (`A, B, C, D`) with asymmetric vs. confirmed edges, v1/v2 capability updates, cooldowns, and unicast source-route forwarding | `InvConfirmedEdgesSymmetricAndIrreflexive`, `InvNoRoutingLoops`, `InvOriginationPolicyRespected`, `InvTtlBoundedAndMonotonic`, `InvCurrentHopOnRouteOrRecipient` |
| [`RequestSyncRSR.tla`](../formal/tla/RequestSyncRSR.tla)<br>([`.cfg`](../formal/tla/RequestSyncRSR.cfg)) | Adversarial inbound RSR packets (disallowed types, directed, future-dated, unsolicited), unicast sliding + hard lifetimes, broadcast windows, and per-peer response rate limiting | `InvAcceptedRsrIsStrictlyAuthorized`, `InvUnicastHardLifetimeEnforced`, `InvBroadcastWindowEnforced`, `InvSyncResponseRateLimitBounded` |
| [`MessageRouter.tla`](../formal/tla/MessageRouter.tla)<br>([`.cfg`](../formal/tla/MessageRouter.cfg)) | Tracked outbox across BLE, Nostr, Courier, and BridgeCourier under reachability flips, failover deadlines, Nostr `OK`s, receipts, and TTL expiry | `InvMonotonicDeliveryState`, `InvNostrOkSuppressesCourierFallback`, `InvCourierDepositCap`, `InvAttemptsBounded`, `InvNoExpiredMessageRetained` |

---

## Layer 3: `proptest` Refinement & Differential Oracles (18 Suites)

Layer 3 closes the abstraction gap between TLA+ models and compiled Rust by driving the actual Rust engines with randomized adversarial action sequences (**500 cases/property locally, 1,000 cases/property in CI**) and checking every invariant and differential oracle on every transition:

- **[`crates/bitchat-wire/tests/formal_properties.rs`](../crates/bitchat-wire/tests/formal_properties.rs) (5 suites):**
  - `prop_outer_packet_roundtrip_and_frame_length_exact`
  - `prop_arbitrary_bytes_never_panic_any_wire_decoder`
  - `prop_gcs_filter_has_zero_false_negatives_vs_hashset_oracle`
  - `prop_fragment_split_and_reassemble_in_any_order_is_exact`
  - `prop_private_message_and_noise_payload_roundtrip`
- **[`crates/bitchat-crypto`](../crates/bitchat-crypto) (4 suites):**
  - [`src/cipher.rs`](../crates/bitchat-crypto/src/cipher.rs): `differential_replay_ring_matches_ideal_hashset_oracle`
  - [`tests/formal_properties.rs`](../crates/bitchat-crypto/tests/formal_properties.rs): `prop_qr_freshness_matches_exact_i128_spec`, `prop_cipher_state_aead_roundtrip_and_tamper_resistance`, `prop_noise_session_refines_tla_lifecycle_invariants`
- **[`crates/bitchat-nostr/tests/formal_properties.rs`](../crates/bitchat-nostr/tests/formal_properties.rs) (4 suites):**
  - `prop_bech32_encode_decode_bijection`
  - `prop_nip44_v2_encrypt_decrypt_roundtrip_and_tamper_rejection`
  - `prop_geohash_bounding_box_always_contains_source_point`
  - `prop_nip13_difficulty_exact_for_arbitrary_hex_ids`
- **[`crates/bitchat-protocol/tests/formal_refinement.rs`](../crates/bitchat-protocol/tests/formal_refinement.rs) (5 suites):**
  - `prop_source_routing_refines_tla_invariants` (including independent BFS shortest-path oracle)
  - `prop_request_sync_rsr_refines_tla_invariants`
  - `prop_gossip_sync_diff_never_misses_packets`
  - `prop_message_router_refines_tla_invariants`
  - `prop_relay_engine_rejects_any_duplicate_hop_loop`

---

## Testing Pyramid & CI Quality Gates

Beyond the 3 formal layers, `bitchat-core` maintains four additional verification tiers:

1. **Cross-Platform Golden Vectors ([`spec/`](../spec)):**
   - [`spec/wire-format-test-vectors.json`](../spec/wire-format-test-vectors.json) — canonical framing, TLV, padding, compression, and packet-ID vectors.
   - [`spec/noise-test-vectors.json`](../spec/noise-test-vectors.json) — official Noise Protocol `XX`/`IK`/`NK`/`X` handshake & transport vectors.
   - [`spec/nostr-fixtures/`](../spec/nostr-fixtures) — frozen legacy Nostr DMs captured from released iOS (`733098bb`) and Android (`b7f0b33d`) builds.
2. **Negative, Truncation & Security Tests:** Prefix-truncation sweeps, zip-bomb ratio enforcement, low-order X25519 key rejection, forged seal/rumor rejection, and protocol corner cases.
3. **Multi-Node E2E Mesh Simulations:** Pure-Rust multi-peer routing, gossip sync, fragmentation, and Noise session simulations (`e2e_mesh_scenarios.rs`, `protocol_e2e_simulation.rs`, `noise_security_and_e2e.rs`, `nostr_security_and_e2e.rs`).
4. **Automated GitHub Actions Workflows:**
   - [`ci.yml`](../.github/workflows/ci.yml) — `rustfmt`, `clippy -D warnings`, dependency-tree invariants, Rust tests (Linux + macOS), golden-bindings diff check, Python / Swift 6 (`-strict-concurrency=complete`) / Kotlin JVM FFI E2E, 5 MiB size gate, and `>= 85%` LLVM line-coverage gate.
   - [`formal-verification.yml`](../.github/workflows/formal-verification.yml) — Layer 1 Kani CBMC, Layer 2 TLA+/TLC, Layer 3 `proptest` refinement (`PROPTEST_CASES=1000`).
   - [`mutation-testing.yml`](../.github/workflows/mutation-testing.yml) — Weekly & manual `cargo-mutants` sweep across all four core crates enforcing per-crate mutation kill-rate floors.
   - [`security-audit.yml`](../.github/workflows/security-audit.yml) — RustSec `cargo audit` on push/PR and weekly schedule.
   - [`release-artifacts.yml`](../.github/workflows/release-artifacts.yml) — Deterministic Android Docker build & Apple XCFramework build + provenance verification.

---

## Running Verification Locally

```sh
./scripts/check-invariants.sh   # Dependency-tree guardrails (zero async / zero C crypto)
./scripts/test-all.sh           # Rust unit/golden/negative/E2E + golden-bindings diff + Python FFI E2E
./scripts/coverage.sh           # LLVM source coverage report (enforces >= 85% line floor)
./scripts/mutants.sh            # Mutation testing via cargo-mutants across core crates
./scripts/verify-formal.sh      # All 3 formal verification layers (Proptest + TLC + Kani)
```
