# Architecture

`bitchat-core` is the shared, pure-Rust protocol engine for **BitChat** (`bitchat-ios` and `bitchat-android`). It provides binary wire framing, cryptography, Nostr interoperability, Groups & Crews, Internet Bridge & Gateway, anti-spam filtering, and mesh protocol state machines in a single synchronous, Sans-I/O codebase.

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
   - Every crate operates purely on bytes, immutable values, and explicit caller-supplied timestamps (`now_ms` / `now_secs`).
   - There are **zero** network sockets, Bluetooth APIs, file-system calls, threads, background timers, or async runtimes (`tokio`, `async-std`, `smol`).
   - Callers feed inbound bytes or events into pure functions or stateful engines and execute the returned commands (`RelayDecision`, `RouterCommand`, `ReassemblyStatus`, `PeerStateReceivePreflight`, `DmRelayEventOutcome`, etc.) on their native platform transports.
   - Enforced automatically in CI by [`scripts/check-invariants.sh`](../scripts/check-invariants.sh).

2. **Pure-Rust Cryptography (Zero C Crypto Conflicts)**
   - All cryptographic primitives (`x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `chacha20`, `aes-gcm`, `k256`, `sha2`, `hmac`, `hkdf`) are pure Rust.
   - `secp256k1-sys` and `openssl-sys` are explicitly banned from the `bitchat-ffi` dependency graph, preventing C symbol collisions with iOS's `BitSecp256k1` and avoiding cross-compilation toolchain fragility.

3. **Explicit Clocks & Deterministic State Machines**
   - No stateful engine reads the system clock directly. Passing `now_ms` / `now_secs` explicitly makes TTL expiry, Noise session timeouts, RSR sync windows, route-failure cooldowns, failover deadlines, Crew Radar expiry, and Nostr retry schedules 100% deterministic—enabling exhaustive property testing, TLA+ refinement, and replayable bug reproduction.

4. **Strict Resource Ceilings & Mobile-Safe Footprint**
   - Release builds use `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, and `strip = true`.
   - CI enforces a **5 MiB** ceiling on the host Linux release `cdylib` (`.github/workflows/ci.yml`), while `scripts/verify-artifacts.sh android` enforces a **10 MiB** per-ABI ceiling on Android JNI `.so` builds (linked with `--pack-dyn-relocs=android` and `--icf=all`) so the library fits comfortably inside iOS Notification Service Extensions (24 MiB RAM limit), Wear OS watches, and low-end Android devices.
   - Every decoder enforces bounded allocations, per-type payload/frame caps, DEFLATE expansion limits, bounded CBOR nesting depth (Cashu), fail-closed FFI validation (no silent integer narrowing or default-0 timestamps), and bounded stream/dedup/LRU caches.

5. **Thin Vendored FFI Boundary**
   - `bitchat-ffi` exposes immutable value types (`Sendable` in Swift 6, `data class` in Kotlin) and 61 `Mutex`-guarded stateful objects via **UniFFI 0.33**.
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
        FFI["crates/bitchat-ffi (cdylib / staticlib — 21 FFI modules, 61 stateful objects)"]
        Proto["bitchat-protocol (Routing, Relay, Gossip/Archive, Router, Courier, Prekeys, BLE Policies, Spam, LiveVoice, Board, DeviceLink, HistoryPolicy, TriBand/LoRa, CashuWallet, Security/0x21, Privacy/Media, Vouch, Bridge, Groups, Nicknames, RichText/Lightning, Peer Utilities, Reactions/Replies, Commands)"]
        Crypto["bitchat-crypto (Noise XX/IK/NK/X, Courier/Prekey Sealing, SealedEnvelope/XChaCha20, Ed25519, Vouch, Board, Scrypt Backup/Link, Cashu BDHKE/DLEQ, TriBand UWB/WiFi, Groups, Remote Media, Rotation, Verification, Channel Enc)"]
        Nostr["bitchat-nostr (k256 Schnorr, NIP-01/44/17/59/98, SharedKeyCache, CustomRelaySettings, Push Gateway, Social/HomeFeed, DM Pipeline, Relay Admission & Reliability, 3d Geo-Relay Hold, Contacts, Favorites, CrewInvite, PlaceFeedSession, Event Builders, Blossom, Interop)"]
        Wire["bitchat-wire (BinaryProtocol, NotificationStreamAssembler, UnifiedPeerId, TLV/Board/TriBand/LoRa/Group/Voice/Vouch/Courier/Cashu V3-V4 Codecs, GCS, Fragments)"]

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
- All inner TLV, binary, and structured codecs (`Announcement`, `AuthenticatedPeerState`, `NoisePayload`, `PrivateMessage`, `ChatMessage`, `FilePacket`, `Fragment`, `RequestSync`, Groups & Crews envelopes/telemetry, `MeshPing`, `VoiceBurst`, `CourierEnvelope`, `PrekeyBundle`, `AnnounceV2`, `NostrCarrier`, reactions/stable IDs/remote media descriptors, Cashu V3/V4 CBOR tokens), Golomb-Coded Set (GCS) filters, and stateful fragment/voice reassembly.
- Noise Protocol (`XX`, `IK`, `NK`, `X`) handshakes, transport AEAD, RFC 6479 sliding-window replay protection, Ed25519 signing/verification, peer-ID binding, verification QR/challenge-response, Groups & Crews cryptography & epoch transitions, Blossom AES-256-GCM remote media sealing, courier tags & rotating peer IDs, and legacy PBKDF2-HMAC-SHA256 + AES-256-GCM password-protected channel encryption.
- Nostr cryptography and protocol engines (BIP-340 Schnorr, NIP-01 wire/filter codecs, verify-before-dedup `RelayInboundAdmissionGate` with forged-signature quarantine, NIP-44 v2, legacy `v2:`, NIP-17/59 gift-wrapping & single-rumor self-copies, NIP-13 PoW, Bech32, `bitchat1:` embedded packets & group embeds, geohash math, SSRF-hardened relay/HTTPS URL normalization including legacy IPv4 forms, strict anti-eclipse geo-relay directory CSV validation, Place Feed NIP-10/13/25/40/92 parsing/ranking & NIP-09 deletion tracking, Blossom BUD-01/02/11 auth, Favorites & Friend Invites with anti-hijacking admission, `VerifiedEventFilter`, event LRU deduplication, peer interop state, and kind-10050 DM relay resolution & retry).
- Mesh topology graph, source-route planning, relay deduplication/forwarding/throttling, gossip sync & RSR validation, multi-transport message routing, multi-layer anti-spam filtering, direct-link Noise auth & rate limiting, peer-state `0x21` generation coordination, HSTS private-media send/transfer planning, geohash/live-location privacy & PRV-1 `PrivacyMode` policy enforcement, Internet Bridge & Gateway state machines, Groups & Crews inbox/outbox/key-delivery/radar/resend state machines, and IRC slash-command parsing & autocomplete.

### Owned by `bitchat-ios` and `bitchat-android`
- Hardware & OS transports: CoreBluetooth / Android BLE GATT, Wi-Fi Aware, Nostr WebSocket pools, Arti Tor embedding, HTTP upload/download to Blossom servers.
- Secure key storage & at-rest sealing: Apple Keychain / Secure Enclave, Android Keystore / `ConversationStorageCipher` / atomic file writes.
- Persistence & UI: Local databases, media capture/compression, push notifications, SwiftUI / Jetpack Compose UI, Wear OS companion logic.
- Scheduling: Driving Sans-I/O timeouts, retry delays, and `tick(now_ms)` deadlines from native Kotlin coroutines or Swift Tasks.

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
| [`crates/bitchat-wire`](../crates/bitchat-wire) | Outer v1/v2 framing, padding, DEFLATE, admission limits, inner TLV/board/Tri-Band/LoRa/group/voice/courier/prekey/carrier/interaction/Cashu V3–V4 codecs, fragmentation, GCS filters | `flate2` (`rust_backend`), `sha2`, `hex`, `base64`, `serde`, `serde_json`, `unicode-segmentation`, `thiserror` |
| [`crates/bitchat-nostr`](../crates/bitchat-nostr) | Nostr keys, BIP-340 Schnorr, Bech32, NIP-01/09/10/13/17/25/40/44/59/92/98, zero-knowledge push gateway & inline decryptor, social profiles/follows & `HomeFeedSession`, verify-before-dedup relay admission & quarantine, legacy `v2:`, `bitchat1:`, geohash, relay/HTTPS SSRF hardening, strict anti-eclipse geo-relay CSV validation, Place Feed, Blossom, Favorites & Friend Invites, event dedup, peer interop, kind-10050 resolver | `k256`, `ed25519-dalek`, `chacha20`, `chacha20poly1305`, `hkdf`, `hmac`, `sha2`, `base64`, `hex`, `serde`, `serde_json`, `url`, `zeroize`, `subtle`, `getrandom`, `bitchat-wire` |
| [`crates/bitchat-crypto`](../crates/bitchat-crypto) | Noise Protocol (`25519_ChaChaPoly_SHA256`), replay window, `NoiseSession`, Ed25519, peer-ID binding, verification QR/challenge-response, Bulletin Board signatures, RFC 7914 scrypt identity backups & multi-device link v2, Cashu NUT-00 BDHKE & NUT-12 offline DLEQ, Tri-Band UWB SAS & Wi-Fi bulk AEAD streaming, Groups & Crews AEAD/epoch state, Blossom AES-256-GCM remote media, peer ID rotation & courier tags, PBKDF2-HMAC-SHA256 + AES-256-GCM channel encryption | `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `aes-gcm`, `k256`, `hkdf`, `hmac`, `sha2`, `base64`, `hex`, `serde`, `serde_json`, `subtle`, `zeroize`, `getrandom`, `bitchat-wire` |
| [`crates/bitchat-protocol`](../crates/bitchat-protocol) | `MeshTopologyGraph`, `RelayEngine`, `PacketDeduplicator`, `GossipSyncEngine`, `RequestSyncTracker`, 3-pass gossip archive validator, `MessageRouter`, `SpamFilter`, `LiveVoiceReassembler`, `BoardStore`, `DeviceLinkingState`, `HistoryPolicyState`, `UwbProximitySession`, `LoRaRelayEngine`, `CashuWalletState` & NUT-02/03/07/09 mint codecs, security/link-auth/rate-limiter/peer-state `0x21`/private-media framing, geohash/remote-media privacy & `LiveLocationAccessPolicy` / `PrivacyMode`, Bridge & Gateway (`CarrierRelayState`, `BridgeTimelineTracker`, `GatewaySession`, `BridgeSession`), Groups & Crews (`GroupRegistry`, `GroupInboxBuffer`, `GroupOutboxQueue`, `GroupKeyDeliveryTracker`, `CrewRadarState`, `GroupMeshResendTracker`), nicknames/disambiguation, rich-text/URL tokenization, reactions/quoted replies, and IRC/mid-string composer commands | `bitchat-wire`, `icu_normalizer`, `icu_properties`, `serde`, `serde_json`, `unicode-segmentation`, `url`, `thiserror` |
| [`crates/bitchat-ffi`](../crates/bitchat-ffi) | UniFFI 0.33 proc-macro bindings (`cdylib` + `staticlib`) exported across 21 modules to Swift, Kotlin, and Python | `uniffi`, `hex`, `serde`, `serde_json`, `thiserror`, `zeroize`, all four core crates |
| [`tools/uniffi-bindgen`](../tools/uniffi-bindgen) | Workspace CLI wrapping `uniffi::uniffi_bindgen_main()` for deterministic binding generation | `uniffi` (`cli`) |

---

## End-to-End Sans-I/O Data Flow

To illustrate how the crates collaborate while keeping all I/O in the native app, consider an inbound BLE packet arriving on a peer:

```mermaid
flowchart TD
    BLE["1. Native BLE GATT callback receives raw bytes"] --> Decode["2. bitchat-wire::decode (DecodeLimits, DEFLATE ratio, PKCS#7 unpad, WirePayloadEncoding)"]
    Decode -->|"Fragment (0x20)"| Frag["FragmentReassembler until Complete(full_frame)"]
    Frag --> Decode

    Decode -->|"Announce (0x01)"| VerifyAnn["bitchat-protocol::preflight_announcement_identity + bitchat-crypto::verify_announcement_binding"]
    VerifyAnn --> Graph["bitchat-protocol::MeshTopologyGraph::update_from_announcement"]

    Decode -->|"NoiseEncrypted (0x11) for local peer"| Decrypt["bitchat-crypto::NoiseSession::decrypt (atomic post-AEAD RFC 6479 replay check)"]
    Decrypt --> Inner["bitchat-wire::NoisePayload::decode (PM / Receipt / 0x20 PrivateFile / 0x21 PeerState)"]
    Inner --> Router["MessageRouter::on_receipt / PeerStateCoordinatorState::preflight_receive"]

    Decode -->|"GroupMessage (0x25)"| Group["GroupInboxBuffer + bitchat-crypto::open_group_message -> CrewRadarState"]
    Decode -->|"NostrCarrier (0x28)"| Bridge["CarrierRelayState + BridgeTimelineTracker"]

    Decode -->|"Forwarding candidate"| Relay["bitchat-protocol::RelayEngine::evaluate_relay"]
    Relay --> Decision["RelayDecision: Drop / ForwardUnicast / Flood"]
    Decision -->|"ForwardUnicast or Flood"| Tx["Native app re-encodes (preserving WirePayloadEncoding) and transmits over BLE / Wi-Fi Aware"]
```

Outbound messages follow the inverse path: `MessageRouter` selects a transport (`BleMesh`, `WifiAware`, `Nostr`, `Courier`, `BridgeCourier`) and returns `RouterCommand`s; `PeerStateCoordinatorState` and `plan_private_media_transfer` gate HSTS-pinned private media; `GroupOutboxQueue` and `GroupMeshResendTracker` coordinate group delivery; `DmRelayListResolverState` and `NostrPeerInteropState` manage NIP-17 kind-10050 fan-out; and the native shell signs/encrypts and writes frames over radio or WebSockets.

---

## Thread Safety & Concurrency Model

- **Stateless Functions:** All encoding, decoding, hashing, signing, URL/SSRF validation, Cashu parsing, command parsing, and single-shot encryption functions are pure, re-entrant, and free of global mutable state.
- **Stateful UniFFI Objects (61 Handles):** Every stateful engine exported from `bitchat-ffi` wraps its inner Rust struct in `std::sync::Mutex` (see the full catalog in [FFI_AND_WRAPPERS.md](FFI_AND_WRAPPERS.md)), making every handle safe to share across Swift 6 actors (`-strict-concurrency=complete`) and Kotlin coroutine dispatchers without data races.
- **Zero Background Threads:** Because `bitchat-core` spawns no threads or executors, platform hosts retain complete control over battery usage, wake locks, and iOS background task budgets.

---

## Further Reading

- [WIRE_AND_PROTOCOL.md](WIRE_AND_PROTOCOL.md) — Binary wire format, TLV/group/voice/Cashu codecs, GCS sync, routing, relay, spam, security/peer-state `0x21`, geohash/live-location privacy & `PrivacyMode`, bridge/gateway, group delivery/radar, and IRC command internals.
- [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md) — Noise Protocol, replay protection, Ed25519 & verification QR, Groups & Crews crypto, Blossom remote media, peer rotation, PBKDF2 channel encryption, NIP-01/44/17/59, legacy `v2:`, relay admission & anti-eclipse CSV validation, favorites anti-hijacking, and zeroization.
- [FFI_AND_WRAPPERS.md](FFI_AND_WRAPPERS.md) — UniFFI architecture across all 21 modules and 61 stateful objects, Android Gradle/JNA integration (including 16 KiB alignment), and iOS/macOS SwiftPM XCFramework integration.
- [FORMAL_VERIFICATION.md](FORMAL_VERIFICATION.md) — 3-layer formal verification (93 Kani CBMC proofs, 6 TLA+/TLC specs with 32 invariants, 23 `proptest` refinement & oracle suites) and CI quality gates.
- [BINARY_PROVENANCE.md](BINARY_PROVENANCE.md) — Reproducible native artifact builds, pinned toolchains, and SHA-256 verification.
- [MOTIVATION.md](MOTIVATION.md) — Project background, design tradeoffs, and historical iOS/Android reconciliation.
