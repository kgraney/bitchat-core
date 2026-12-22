# Architecture

`bitchat-core` is the shared, pure-Rust protocol engine for **BitChat** (`bitchat-ios` and `bitchat-android`). It consolidates binary wire framing, cryptography, Nostr interoperability, and mesh protocol state machines into a single audited codebase so iOS and Android clients remain wire-compatible and cannot drift apart.

## Contents

- [Core Design Principles](#core-design-principles)
- [System Boundary: `bitchat-core` vs. Native Apps](#system-boundary-bitchat-core-vs-native-apps)
- [Workspace Crate Dependency Graph](#workspace-crate-dependency-graph)
- [End-to-End Sans-I/O Data Flow](#end-to-end-sans-io-data-flow)
- [Reconciled iOS / Android Divergences](#reconciled-ios--android-divergences)
- [Thread Safety & Concurrency Model](#thread-safety--concurrency-model)
- [Further Reading](#further-reading)

---

## Core Design Principles

1. **Pure, Synchronous, Sans-I/O Core**
   - Every crate operates purely on bytes, immutable values, and explicit caller-supplied timestamps (`now_ms: u64` / `now_secs: i64`).
   - There are **zero** network sockets, Bluetooth APIs, file-system calls, threads, background timers, or async runtimes (`tokio`, `async-std`, `smol`).
   - Callers feed inbound bytes or events into pure functions or stateful engines and execute the returned commands (`RelayDecision`, `RouterCommand`, `ReassemblyStatus`, etc.) on their native platform transports.
   - Enforced automatically in CI by [`scripts/check-invariants.sh`](../scripts/check-invariants.sh).

2. **Pure-Rust Cryptography (Zero C Crypto Conflicts)**
   - All cryptographic primitives (`x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `chacha20`, `k256`, `sha2`, `hmac`, `hkdf`) are pure Rust.
   - `secp256k1-sys` and `openssl-sys` are explicitly banned from the `bitchat-ffi` dependency graph, preventing C symbol collisions with iOS's `BitSecp256k1` and avoiding cross-compilation toolchain fragility.

3. **Explicit Clocks & Deterministic State Machines**
   - No stateful engine reads the system clock directly. Passing `now_ms` explicitly makes TTL expiry, Noise session timeouts, RSR sync windows, route-failure cooldowns, and failover deadlines 100% deterministic—enabling exhaustive property testing, TLA+ refinement, and replayable bug reproduction.

4. **Strict Resource Ceilings & Mobile-Safe Footprint**
   - Release builds use `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, and `strip = true`.
   - CI enforces a hard **5 MiB** release binary ceiling so the library fits comfortably inside iOS Notification Service Extensions (24 MiB RAM limit), Wear OS watches, and low-end Android devices.
   - Every decoder enforces bounded allocations, per-type payload/frame caps, DEFLATE expansion limits, and bounded stream/dedup caches.

5. **Thin Vendored FFI Boundary**
   - `bitchat-ffi` exposes immutable value types (`Sendable` in Swift 6, `data class` in Kotlin) and `Mutex`-guarded stateful objects via **UniFFI 0.29**.
   - Prebuilt binaries are generated reproducibly with pinned toolchains, checked-in bindings, `PROVENANCE.json`, and `SHA256SUMS` (see [BINARY_PROVENANCE.md](BINARY_PROVENANCE.md)).

---

## System Boundary: `bitchat-core` vs. Native Apps

```text
+-----------------------------------------------------------------------------+
|                    Native Platform Apps (iOS / Android)                     |
|                                                                             |
|  UI (SwiftUI / Compose)   |  Storage (SQLite / Keychain / Android Keystore) |
|  BLE / Wi-Fi Aware I/O    |  Nostr WebSockets / Tor (Arti) / Push (APNs)    |
|  Audio / Camera / Files   |  Timers & Lifecycle (Coroutines / Swift Concur) |
+-------------------------------------+---------------------------------------+
                                      |
                        UniFFI Generated Bindings
             (Swift: BitChatCore.swift  |  Kotlin: bitchat_core.kt)
                                      |
+-------------------------------------v---------------------------------------+
|                       bitchat-core (Pure Rust, Sans-I/O)                    |
|                                                                             |
|  +-----------------------------------------------------------------------+  |
|  |                     crates/bitchat-ffi (cdylib/staticlib)             |  |
|  +--------+-------------------+-------------------+----------------------+  |
|           |                   |                   |                         |
|           v                   v                   v                         |
|  +-----------------+  +---------------+  +-------------------+              |
|  | bitchat-protocol|  | bitchat-crypto|  |   bitchat-nostr   |              |
|  | - Topology Graph|  | - Noise XX/IK |  | - k256 Schnorr    |              |
|  | - Source Routing|  |   NK / X      |  | - NIP-44 v2       |              |
|  | - Relay Engine  |  | - Replay Ring |  | - Legacy v2: AEAD |              |
|  | - Gossip Sync   |  | - Ed25519     |  | - NIP-17/59 Wrap  |              |
|  | - MessageRouter |  | - Peer Binding|  | - Geohash & PoW   |              |
|  +--------+--------+  +-------+-------+  +---------+---------+              |
|           |                   |                    |                        |
|           +-------------------+--------------------+                        |
|                               v                                             |
|                    +---------------------+                                  |
|                    |    bitchat-wire     |                                  |
|                    | - BinaryProtocol    |                                  |
|                    | - Padding / Deflate |                                  |
|                    | - Admission Limits  |                                  |
|                    | - TLV Codecs & GCS  |                                  |
|                    | - Fragmentation     |                                  |
|                    +---------------------+                                  |
+-----------------------------------------------------------------------------+
```

### Owned by `bitchat-core`
- Outer v1/v2 binary packet framing, compression, PKCS#7 padding, signing preimages, and sync packet IDs.
- All inner TLV codecs (`Announcement`, `AuthenticatedPeerState`, `NoisePayload`, `PrivateMessage`, `ChatMessage`, `FilePacket`, `Fragment`, `RequestSync`), Golomb-Coded Set (GCS) filters, and stateful fragment reassembly.
- Noise Protocol (`XX`, `IK`, `NK`, `X`) handshakes, transport AEAD, RFC 6479 sliding-window replay protection, Ed25519 signing/verification, peer-ID binding, and QR freshness checks.
- Nostr cryptography (BIP-340 Schnorr, NIP-44 v2, legacy `v2:` XChaCha20-Poly1305, NIP-17/59 gift-wrapping, NIP-13 PoW, Bech32 `npub`/`nsec`, `bitchat1:` embedded packets, geohash math, relay URL hardening).
- Mesh topology graph, source-route planning, deduplication, relay forwarding/throttling, gossip sync & RSR validation, and multi-transport private message routing.

### Owned by `bitchat-ios` and `bitchat-android`
- Hardware & OS transports: CoreBluetooth / Android BLE GATT, Wi-Fi Aware, Nostr WebSocket pools, Arti Tor embedding.
- Secure key storage: Apple Keychain / Secure Enclave, Android Keystore / EncryptedSharedPreferences.
- Persistence & UI: Local databases, media capture/compression, push notifications, SwiftUI / Jetpack Compose UI, Wear OS companion logic.
- Scheduling: Driving Sans-I/O `tick(now_ms)` deadlines from native coroutines or Swift Tasks.

---

## Workspace Crate Dependency Graph

```text
                bitchat-ffi
               /   |   |   \
              v    v   v    v
bitchat-protocol   |   |   bitchat-nostr
       |           |   |         |
       |           v   |         |
       |     bitchat-crypto      |
       |           |             |
       +-----------+-------------+
                   v
              bitchat-wire
```

| Crate | Purpose | Key External Dependencies |
|---|---|---|
| [`crates/bitchat-wire`](../crates/bitchat-wire) | Outer v1/v2 framing, padding, DEFLATE, admission limits, inner TLV codecs, fragmentation, GCS filters | `flate2` (`rust_backend`), `sha2`, `hex`, `thiserror` |
| [`crates/bitchat-nostr`](../crates/bitchat-nostr) | Nostr keys, BIP-340 Schnorr, Bech32, NIP-01/13/17/44/59, legacy `v2:`, `bitchat1:`, geohash, relay URLs | `k256`, `chacha20`, `chacha20poly1305`, `hkdf`, `hmac`, `sha2`, `base64`, `serde_json`, `url`, `zeroize`, `subtle`, `getrandom`, `bitchat-wire` |
| [`crates/bitchat-crypto`](../crates/bitchat-crypto) | Noise Protocol (`25519_ChaChaPoly_SHA256`), replay window, `NoiseSession`, Ed25519, peer-ID binding, QR freshness | `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `sha2`, `hmac`, `subtle`, `zeroize`, `getrandom`, `bitchat-wire` |
| [`crates/bitchat-protocol`](../crates/bitchat-protocol) | `MeshTopologyGraph`, `RelayEngine`, `PacketDeduplicator`, `GossipSyncEngine`, `RequestSyncTracker`, `MessageRouter` | `bitchat-wire`, `thiserror` |
| [`crates/bitchat-ffi`](../crates/bitchat-ffi) | UniFFI 0.29 proc-macro bindings (`cdylib` + `staticlib`) exported to Swift, Kotlin, and Python | `uniffi`, all four core crates |
| [`tools/uniffi-bindgen`](../tools/uniffi-bindgen) | Workspace CLI wrapping `uniffi::uniffi_bindgen_main()` for deterministic binding generation | `uniffi` (`cli`) |

---

## End-to-End Sans-I/O Data Flow

To illustrate how the crates collaborate while keeping all I/O in the native app, consider an inbound BLE packet arriving on a peer:

```text
1. Native BLE GATT callback receives raw bytes
       │
       ▼
2. bitchat-wire::decode(bytes)
   - Enforces per-type DecodeLimits & DEFLATE ratio
   - Unpads PKCS#7, preserves WirePayloadEncoding
   - If Fragment (0x20), feeds FragmentReassembler until Complete(full_frame)
       │
       ├──► If Announce (0x01):
       │      bitchat-crypto::verify_announcement_binding(packet)
       │      ──► bitchat-protocol::MeshTopologyGraph::update_from_announcement(...)
       │
       ├──► If NoiseEncrypted (0x11) addressed to local peer:
       │      bitchat-crypto::NoiseSession::decrypt(payload, now_ms)
       │      - Validates 1024-packet RFC 6479 replay window (atomic post-AEAD)
       │      ──► bitchat-wire::NoisePayload::decode(...) -> PrivateMessage / Receipt
       │      ──► bitchat-protocol::MessageRouter::on_receipt(...)
       │
       └──► Otherwise (candidate for forwarding):
              bitchat-protocol::RelayEngine::evaluate_relay(packet, net_size, now_ms, rng)
              ──► Returns RelayDecision::{Drop, ForwardUnicast, Flood}
              ──► Native app encodes returned packet (preserving WirePayloadEncoding)
                  and transmits over BLE / Wi-Fi Aware
```

Outbound private messages follow the inverse path: `MessageRouter` chooses a transport (`BleMesh`, `WifiAware`, `Nostr`, `Courier`, `BridgeCourier`) and returns `RouterCommand`s; the native app encrypts via `NoiseSession` (mesh) or `bitchat-nostr::create_private_message` (Nostr), attaches any source route from `MeshTopologyGraph::plan_source_route_for_packet`, encodes via `bitchat-wire`, and writes to the radio or WebSocket.

---

## Reconciled iOS / Android Divergences

Auditing the independent `bitchat-ios` (`BitFoundation`) and `bitchat-android` implementations uncovered protocol and cryptographic divergences that `bitchat-core` resolves into one canonical specification:

### Outer Wire Framing & Limits (`bitchat-wire`)

| Area | Prior `bitchat-ios` | Prior `bitchat-android` | `bitchat-core` Canonical Resolution |
|---|---|---|---|
| **MessageType registry** | 17 types (`0x01`–`0x2C`) | 9 enum cases + 7 raw bytes (missing `0x2C`) | Single 17-type `MessageType` registry; outer packet preserves raw `u8` for forward compatibility |
| **`isRSR` flag (`0x10`)** | Preserved on decode/relay; cleared in signing preimage | Ignored (silently dropped on relay) | Preserved on `BitchatPacket.is_rsr`, cleared in signing preimage |
| **Wire padding blocks** | 256-byte stride `[256..2048]` (`dataSize <= blockSize`) | Legacy `[256, 512, 1024, 2048]` (`dataSize + 16 <= blockSize`) | Canonical 256-byte stride on encode (compatible with PKCS#7 `unpad`) |
| **Signing preimages** | Legacy `signingBlockSize` + dual verification for iOS 2.0/2.1 wire-padded signatures | Single legacy preimage | Exposes both `encode_packet_for_signing()` and `signing_preimages_for_verification()` |
| **Trailing bytes on decode** | Strict `offset == validCount` before unpad retry | Only checked `raw.size >= expectedSize` | Strict `offset == valid_len` before unpad retry |
| **Media cap & deflate ratio** | `MAX_FRAMED_FILE_BYTES` (~1.18 MiB) + `32×` media deflate ratio | `10_485_760` B (10 MiB) + `1032×` media deflate ratio | Canonical strict `DecodeLimits::canonical()` default + explicit `DecodeLimits::android_compat()` transition profile |
| **DEFLATE decode** | Raw DEFLATE (RFC 1951) | Raw DEFLATE + RFC 1950 zlib fallback + strict EOF | Raw DEFLATE encode; strict exact-size/EOF/no-trailing-bytes decode with RFC 1950 fallback |
| **`shouldCompress` heuristic** | 256 B entropy probe (`100..512`), full `< 231` scan (`>= 512`) | Full `< 0.9 * min(len, 256)` scan | Canonical iOS heuristic; `WirePayloadEncoding` preserves originator bytes verbatim on relay |

### Inner Codecs, Cryptography & Protocol State Machines

| Crate | Key Reconciled Behavior |
|---|---|
| **`bitchat-wire`** | Canonical minimal little-endian `PeerCapabilities`; `unknown_tlvs` preserved for forward compatibility; automatic prerelease `0x09` → canonical `0x20` private-file upgrade; UTF-8 byte-length framing; bounded explicit-clock fragment reassembly. |
| **`bitchat-nostr`** | Unified NIP-44 v2 + legacy `v2:` decryption with anti-downgrade & anti-forgery checks; 22 h outbound gift-wrap backdating ceiling inside iOS's 24 h lookback; fresh unlinkable random 8-byte sender IDs for recipient-less geohash DMs/acks. |
| **`bitchat-crypto`** | Replaced Android's Southern Storm Java Noise stack with pure-Rust Noise Rev 34; unified 4-byte BE extracted transport nonce & 1024-packet RFC 6479 replay ring; strict `expected_remote_peer_id` verification before transport exposure; overflow-safe `i128` QR timestamp freshness; `.privateFile` size extension. |
| **`bitchat-protocol`** | Unified 6-gate `SOURCE_ROUTING.md` §8 origination policy; strict two-way confirmed neighbor edges; `WirePayloadEncoding` byte preservation on relay; strict RSR type allowlist & sliding/hard lifetimes; monotonic `MessageRouter` outbox states. |

---

## Thread Safety & Concurrency Model

- **Stateless Functions:** All encoding, decoding, hashing, signing, and single-shot encryption functions are pure, re-entrant, and free of global mutable state.
- **Stateful UniFFI Objects:** `FragmentReassembler`, `NoiseSession`, `MeshTopologyGraph`, `RelayEngine`, `GossipSyncEngine`, and `MessageRouter` wrap their inner Rust structs in `std::sync::Mutex` inside `bitchat-ffi`, making every handle safe to share across Swift 6 actors (`-strict-concurrency=complete`) and Kotlin coroutine dispatchers without data races.
- **Zero Background Threads:** Because `bitchat-core` spawns no threads or executors, platform hosts retain complete control over battery usage, wake locks, and iOS background task budgets.

---

## Further Reading

- [WIRE_AND_PROTOCOL.md](WIRE_AND_PROTOCOL.md) — Binary wire format, TLV codecs, GCS sync, source routing, relay, and message router internals.
- [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md) — Noise Protocol, replay protection, Ed25519 peer-ID binding, NIP-44 v2, legacy `v2:`, and zeroization.
- [FFI_AND_WRAPPERS.md](FFI_AND_WRAPPERS.md) — UniFFI architecture, Android Gradle/JNA integration (including 16 KiB alignment), and iOS/macOS SwiftPM XCFramework integration.
- [FORMAL_VERIFICATION.md](FORMAL_VERIFICATION.md) — 3-layer formal verification (Kani CBMC, TLA+/TLC, `proptest` refinement) and CI quality gates.
- [BINARY_PROVENANCE.md](BINARY_PROVENANCE.md) — Reproducible native artifact builds, pinned toolchains, and SHA-256 verification.
