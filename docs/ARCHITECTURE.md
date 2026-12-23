# Architecture

`bitchat-core` is the shared, pure-Rust protocol engine for **BitChat** (`bitchat-ios` and `bitchat-android`). It provides binary wire framing, cryptography, Nostr interoperability, and mesh protocol state machines in a single synchronous, Sans-I/O codebase.

## Contents

- [Core Design Principles](#core-design-principles)
- [System Boundary: `bitchat-core` vs. Native Apps](#system-boundary-bitchat-core-vs-native-apps)
- [Workspace Crate Dependency Graph](#workspace-crate-dependency-graph)
- [End-to-End Sans-I/O Data Flow](#end-to-end-sans-io-data-flow)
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
   - Prebuilt binaries are generated reproducibly with pinned toolchains, golden-snapshot-verified bindings, `PROVENANCE.json`, and `SHA256SUMS` (see [BINARY_PROVENANCE.md](BINARY_PROVENANCE.md)).

---

## System Boundary: `bitchat-core` vs. Native Apps

```mermaid
flowchart TD
    subgraph Native["Native Platform Apps (iOS / Android)"]
        UI["UI (SwiftUI / Jetpack Compose) & Storage (SQLite / Keychain / Keystore)"]
        IO["BLE / Wi-Fi Aware I/O, Nostr WebSockets, Tor (Arti), APNs & Timers"]
    end

    subgraph Core["bitchat-core (Pure Rust, Sans-I/O)"]
        FFI["crates/bitchat-ffi (cdylib / staticlib)"]
        Proto["bitchat-protocol (Topology, Source Routing, Relay, Gossip Sync, MessageRouter)"]
        Crypto["bitchat-crypto (Noise XX/IK/NK/X, Replay Ring, Ed25519, Peer Binding)"]
        Nostr["bitchat-nostr (k256 Schnorr, NIP-44 v2, Legacy v2:, NIP-17/59, Geohash, PoW)"]
        Wire["bitchat-wire (BinaryProtocol, Padding, DEFLATE, Limits, TLV Codecs, GCS, Fragments)"]

        FFI --> Proto
        FFI --> Crypto
        FFI --> Nostr
        FFI --> Wire
        Proto --> Wire
        Crypto --> Wire
        Nostr --> Wire
    end

    Native -->|"UniFFI Bindings (BitChatCore.swift / bitchat_core.kt)"| FFI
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

```mermaid
flowchart TD
    FFI["bitchat-ffi"] --> Proto["bitchat-protocol"]
    FFI --> Crypto["bitchat-crypto"]
    FFI --> Nostr["bitchat-nostr"]
    FFI --> Wire["bitchat-wire"]
    Proto --> Wire
    Crypto --> Wire
    Nostr --> Wire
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

```mermaid
flowchart TD
    BLE["1. Native BLE GATT callback receives raw bytes"] --> Decode["2. bitchat-wire::decode (enforces DecodeLimits, DEFLATE ratio, PKCS#7 unpad, preserves WirePayloadEncoding)"]
    Decode -->|"Fragment (0x20)"| Frag["FragmentReassembler until Complete(full_frame)"]
    Frag --> Decode

    Decode -->|"Announce (0x01)"| VerifyAnn["bitchat-crypto::verify_announcement_binding"]
    VerifyAnn --> Graph["bitchat-protocol::MeshTopologyGraph::update_from_announcement"]

    Decode -->|"NoiseEncrypted (0x11) for local peer"| Decrypt["bitchat-crypto::NoiseSession::decrypt (atomic post-AEAD RFC 6479 replay check)"]
    Decrypt --> Inner["bitchat-wire::NoisePayload::decode (PrivateMessage / Receipt)"]
    Inner --> Router["bitchat-protocol::MessageRouter::on_receipt"]

    Decode -->|"Forwarding candidate"| Relay["bitchat-protocol::RelayEngine::evaluate_relay"]
    Relay --> Decision["RelayDecision: Drop / ForwardUnicast / Flood"]
    Decision -->|"ForwardUnicast or Flood"| Tx["Native app re-encodes (preserving WirePayloadEncoding) and transmits over BLE / Wi-Fi Aware"]
```

Outbound private messages follow the inverse path: `MessageRouter` chooses a transport (`BleMesh`, `WifiAware`, `Nostr`, `Courier`, `BridgeCourier`) and returns `RouterCommand`s; the native app encrypts via `NoiseSession` (mesh) or `bitchat-nostr::create_private_message` (Nostr), attaches any source route from `MeshTopologyGraph::plan_source_route_for_packet`, encodes via `bitchat-wire`, and writes to the radio or WebSocket.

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
- [MOTIVATION.md](MOTIVATION.md) — Project background, design tradeoffs, and historical iOS/Android reconciliation.
