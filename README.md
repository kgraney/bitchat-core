# bitchat-core

**`bitchat-core`** is the shared, pure-Rust, formally verified protocol core for **`bitchat-ios`** and **`bitchat-android`**.

It unifies BitChat's binary wire framing, cryptography, Nostr interoperability, and mesh routing/sync state machines into one synchronous **Sans-I/O** library—exported via **UniFFI 0.29** as reproducible vendored native artifacts (`BitChatCoreFFI.xcframework` for Apple platforms and 16 KiB-aligned `libbitchat_core.so` for Android)—so iOS and Android clients stay byte-for-byte compatible and cannot diverge.

---

## Architecture at a Glance

```text
      bitchat-ios (Swift 6 / SwiftPM)         bitchat-android (Kotlin / Gradle + JNA)
                     \                                       /
                      v                                     v
           BitChatCoreFFI.xcframework             libbitchat_core.so (4 ABIs, 16 KiB aligned)
                      \                                     /
                       +---------------> + <---------------+
                                         |
                          crates/bitchat-ffi (UniFFI 0.29)
                         /        |              |        \
                        v         v              v         v
             bitchat-protocol  bitchat-crypto  bitchat-nostr
                     \              |              /
                      +------------>+<------------+
                                    |
                                    v
                              bitchat-wire
```

- **Pure, Synchronous, Sans-I/O:** Zero async runtime (`tokio`, `async-std`, `smol`), zero network/BLE/disk I/O, and explicit caller-supplied clocks (`now_ms`) for deterministic behavior.
- **Pure-Rust Cryptography:** Zero C crypto dependencies (`secp256k1-sys` and `openssl-sys` are banned in CI), preventing symbol collisions with iOS native packages and simplifying reproducible builds.
- **Mobile & Extension Safe:** Size-optimized release profile (`opt-level = "z"`, LTO, `panic = "abort"`, stripped) under a CI-enforced **5 MiB** binary budget—safe for iOS Notification Service Extensions (24 MiB RAM limit) and Wear OS.

---

## Documentation Guide

Start with the document that matches what you're working on:

| Document | Best For | Covers |
|---|---|---|
| **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** | New contributors & reviewers | System boundary vs. native apps, crate DAG, end-to-end Sans-I/O packet flow, Slices 1–5 overview, and concurrency model. |
| **[docs/WIRE_AND_PROTOCOL.md](docs/WIRE_AND_PROTOCOL.md)** | Protocol & mesh engineers | Outer v1/v2 frame layout, 17-type `MessageType` admission limits, padding/DEFLATE, inner TLV codecs, GCS sync, and `MeshTopologyGraph` / `RelayEngine` / `GossipSyncEngine` / `MessageRouter`. |
| **[docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md)** | Security auditors | Key hierarchy & `PeerID` binding, Noise Rev 34 (`XX`/`IK`/`NK`/`X`), 1024-packet RFC 6479 replay window, Ed25519 signatures, QR freshness, NIP-44 v2, legacy `v2:`, NIP-17/59, and zeroization. |
| **[docs/FFI_AND_WRAPPERS.md](docs/FFI_AND_WRAPPERS.md)** | iOS & Android engineers | UniFFI 0.29 exports, Android `:core:bitchat-core` Gradle/JNA (`5.17.0` 16 KiB alignment), iOS/macOS SwiftPM XCFramework, Kotlin/Swift examples, and adding new FFI APIs. |
| **[docs/FORMAL_VERIFICATION.md](docs/FORMAL_VERIFICATION.md)** | Verification & QA | 3-layer formal verification: **20 Kani CBMC proofs**, **4 TLA+/TLC specs (19 safety invariants)**, **18 `proptest` refinement suites**, golden vectors, coverage, and CI gates. |
| **[docs/BINARY_PROVENANCE.md](docs/BINARY_PROVENANCE.md)** | Release & supply-chain audits | Pinned Docker Android NDK r27d & Apple XCFramework reproducible builds, `PROVENANCE.json`, `SHA256SUMS`, and GitHub Release pipeline. |
| **[docs/SLICE_1_DESIGN.md](docs/SLICE_1_DESIGN.md)** | Historical context | Original Slice 1 iOS/Android wire-format divergence audit. |

---

## Workspace Crates (Slices 1–5)

| Crate | Slice(s) | Summary |
|---|---|---|
| [`crates/bitchat-wire`](crates/bitchat-wire) | **Slices 1 & 2** | Outer v1/v2 `BinaryProtocol` framing, 17-type `MessageType` registry (`0x01`–`0x2C`), PKCS#7 padding, raw-DEFLATE (+ RFC 1950 fallback), per-type `DecodeLimits`, deterministic 16-byte sync packet IDs, inner TLV codecs (`Announcement`, `AuthenticatedPeerState`, `NoisePayload`, `PrivateMessage`, `ChatMessage`, `FilePacket`, `Fragment`, `RequestSync`), Golomb-Coded Set (`GcsFilter`), and stateful `FragmentReassembler`. |
| [`crates/bitchat-nostr`](crates/bitchat-nostr) | **Slice 3** | Pure-Rust secp256k1 (`k256`), BIP-340 Schnorr signing/verification, BIP-173 Bech32 (`npub`/`nsec`), NIP-01 canonical events with tag bounds, NIP-13 Proof-of-Work, NIP-44 v2 AEAD, backward-compatible legacy `v2:` XChaCha20-Poly1305, NIP-17/59 gift-wrapping & strict anti-forgery/anti-downgrade decryption, `bitchat1:` embedded packets, geohash math, and DM relay URL hardening. |
| [`crates/bitchat-crypto`](crates/bitchat-crypto) | **Slice 4** | Noise Protocol Rev 34 (`XX`, `IK`, `NK`, `X`) over `25519_ChaChaPoly_SHA256`, low-order key rejection, zeroized secrets, BitChat 4-byte BE transport framing with 1024-packet RFC 6479 circular-bitmap replay protection, Sans-I/O `NoiseSession` with pre-exposure `expected_remote_peer_id` binding & `.privateFile` extension, Ed25519 dual-preimage packet signing, `verify_announcement_binding`, and `i128` QR freshness. |
| [`crates/bitchat-protocol`](crates/bitchat-protocol) | **Slice 5** | `MeshTopologyGraph` (strict two-way confirmed edges, deterministic BFS v2 source routing, all 6 gates of `SOURCE_ROUTING.md` §8), `RelayEngine` & `PacketDeduplicator` (loop rejection, `WirePayloadEncoding` preservation, adaptive flood throttling), `GossipSyncEngine` & `RequestSyncTracker` (GCS diffing, RSR allowlist/lifetimes, 8/30 s rate limit), and `MessageRouter` (multi-transport outbox, 4 s failover, Nostr `OK` courier suppression, monotonic delivery states). |
| [`crates/bitchat-ffi`](crates/bitchat-ffi) | **All Slices** | Thin UniFFI 0.29 proc-macro facade exporting all stateless functions, value types, and `Mutex`-guarded stateful engines (`FragmentReassembler`, `NoiseSession`, `MeshTopologyGraph`, `RelayEngine`, `GossipSyncEngine`, `MessageRouter`) to Swift 6, Kotlin/Android, and Python. |
| [`spec/`](spec) | **Shared Spec** | Cross-platform golden vectors (`wire-format-test-vectors.json`, `noise-test-vectors.json`) and frozen released iOS (`733098bb`) & Android (`b7f0b33d`) legacy Nostr DM fixtures. |

---

## Testing & Formal Verification

Run the standalone verification suite locally (zero dependency on `bitchat-ios` or `bitchat-android`):

```sh
./scripts/check-invariants.sh   # Enforce zero async runtime & zero C crypto dependencies
./scripts/test-all.sh           # Rust unit, golden, negative/fuzz, multi-node E2E & Python FFI E2E
./scripts/coverage.sh           # LLVM source-based coverage report (enforces >= 85% line floor)
./scripts/verify-formal.sh      # Layer 3 (proptest) + Layer 2 (TLA+/TLC) + Layer 1 (Kani CBMC)
```

All gates run automatically in GitHub Actions:
- [ci.yml](.github/workflows/ci.yml) — `rustfmt`, `clippy -D warnings`, invariants, Linux + macOS Rust tests, binding freshness diff check, Python / Swift 6 (`-strict-concurrency=complete`) / Kotlin JVM FFI E2E, 5 MiB size gate, and `>= 85%` LLVM coverage gate.
- [formal-verification.yml](.github/workflows/formal-verification.yml) — 20 Kani CBMC proofs, 4 TLA+/TLC protocol models, and 18 `proptest` refinement suites (`PROPTEST_CASES=1000`).
- [security-audit.yml](.github/workflows/security-audit.yml) — RustSec `cargo audit` on push/PR and weekly schedule.
- [release-artifacts.yml](.github/workflows/release-artifacts.yml) — Reproducible Android + Apple artifact builds and release publishing.

---

## Building Reproducible Native Artifacts

```sh
# 1. Regenerate checked-in Swift & Kotlin UniFFI bindings
./scripts/generate-bindings.sh

# 2. Build & verify reproducible 4-ABI Android JNI bundle (pinned Rust 1.100.1 + NDK r27d container, 16 KiB aligned)
./scripts/rebuild-android-in-container.sh

# 3. Build & verify reproducible Apple XCFramework + SwiftPM bundle (macOS + Xcode)
./scripts/build-apple.sh

# 4. Re-verify SHA256SUMS, PROVENANCE.json, host-path leaks, and ELF 16 KiB alignment
./scripts/verify-artifacts.sh android
./scripts/verify-artifacts.sh apple
```

See [docs/BINARY_PROVENANCE.md](docs/BINARY_PROVENANCE.md) and [docs/FFI_AND_WRAPPERS.md](docs/FFI_AND_WRAPPERS.md) for packaging and app integration details.
