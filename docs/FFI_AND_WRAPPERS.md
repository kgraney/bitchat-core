# UniFFI Bridge & Platform Wrappers (iOS & Android)

`bitchat-core` exposes its Rust API to Swift (`bitchat-ios`), Kotlin (`bitchat-android`), and Python (standalone C-ABI E2E testing) via **UniFFI 0.29** ([`crates/bitchat-ffi`](../crates/bitchat-ffi)). Native binaries are distributed as reproducible vendored artifacts so iOS and Android contributors do **not** need a Rust toolchain installed to build or test the mobile apps.

## Contents

- [1. How the UniFFI Boundary Works](#1-how-the-uniffi-boundary-works)
- [2. Exported API Surface](#2-exported-api-surface)
- [3. Android Wrapper & Integration (`bitchat-android`)](#3-android-wrapper--integration-bitchat-android)
- [4. iOS & macOS Wrapper & Integration (`bitchat-ios`)](#4-ios--macos-wrapper--integration-bitchat-ios)
- [5. Adding or Updating an FFI API](#5-adding-or-updating-an-ffi-api)
- [6. Standalone Cross-Language FFI E2E Tests](#6-standalone-cross-language-ffi-e2e-tests)

---

## 1. How the UniFFI Boundary Works

`crates/bitchat-ffi` compiles to both a dynamic library (`cdylib`: `libbitchat_core.so` / `.dylib`) and a static library (`staticlib`: `libbitchat_core.a`) using UniFFI proc-macro scaffolding (`uniffi::setup_scaffolding!()`):

- **Value Types (`#[derive(uniffi::Record)]`, `#[derive(uniffi::Enum)]`, `#[derive(uniffi::Error)]`):**
  - Immutable data structures mapped to Swift `struct`/`enum` (conforming to `Sendable`, `Equatable`, `Hashable`) and Kotlin `data class` / `sealed class` / `Exception`.
  - Byte buffers cross the C-ABI cleanly as Rust `Vec<u8>` ↔ Swift `Data` ↔ Kotlin `ByteArray`.
- **Stateful Engine Objects (`#[derive(uniffi::Object)]`):**
  - Exported as opaque, reference-counted handles with `std::sync::Mutex` interior mutability so concurrent calls from Swift 6 actors or Kotlin coroutines are data-race free.
  - In Kotlin, every UniFFI object implements `AutoCloseable`, allowing deterministic native cleanup with `.use { ... }` (or explicit `.close()`).
  - The six exported stateful engines are:
    1. `FragmentReassembler` (`bitchat-wire`)
    2. `NoiseSession` (`bitchat-crypto`)
    3. `MeshTopologyGraph` (`bitchat-protocol`)
    4. `RelayEngine` (`bitchat-protocol`)
    5. `GossipSyncEngine` (`bitchat-protocol`)
    6. `MessageRouter` (`bitchat-protocol`)
- **Binding Configuration ([`crates/bitchat-ffi/uniffi.toml`](../crates/bitchat-ffi/uniffi.toml)):**
  - **Swift:** Module `BitChatCore` wrapping C module `BitChatCoreFFI` (`BitChatCoreFFI.h` + `module.modulemap`).
  - **Kotlin:** Package `com.bitchat.core`, loading native library `"bitchat_core"` via JNA.
- **On-the-Fly Generation & Golden Snapshots:**
  - `./scripts/generate-bindings.sh` generates Swift and Kotlin bindings on the fly under `bindings/` (excluded by `.gitignore`; only the hand-written [`bindings/swift/Package.swift`](../bindings/swift/Package.swift) manifest is tracked under `bindings/`).
  - Checked-in golden snapshots live under [`tests/golden_bindings/`](../tests/golden_bindings) and are diffed byte-for-byte against freshly generated outputs by [`tests/test_golden_bindings.py`](../tests/test_golden_bindings.py) so every FFI surface change is intentional and reviewable.

---

## 2. Exported API Surface

| FFI Source Module | Domain | Key Exported Types & Functions |
|---|---|---|
| [`crates/bitchat-ffi/src/lib.rs`](../crates/bitchat-ffi/src/lib.rs) | Wire Framing & Codecs | `encode_packet`, `decode_packet`, `decode_packet_with_limits`, `expected_frame_length`, `encode_packet_for_signing`, `signing_preimages_for_verification`, `compute_packet_id`, PKCS#7 padding, `DecodeLimits`, `PeerCapabilities`, `PeerID`/fingerprint helpers, inner TLV codecs (`Announcement`, `AuthenticatedPeerState`, `NoisePayload`, `PrivateMessage`, `ChatMessage`, `FilePacket`, `Fragment`, `RequestSync`), GCS filters, and `FragmentReassembler` |
| [`crates/bitchat-ffi/src/nostr.rs`](../crates/bitchat-ffi/src/nostr.rs) | Nostr & Geohash | `nostr_generate_keypair`, BIP-340 Schnorr sign/verify, Bech32 `npub`/`nsec`, NIP-01 event ID/signing/parsing, NIP-13 PoW mining/validation, NIP-44 v2 encrypt/decrypt, legacy `v2:` encrypt/decrypt, `nostr_create_private_message` / `nostr_decrypt_private_message` (NIP-17/59), `bitchat1:` embedded PM/ack codecs, geohash encode/decode/neighbors, and DM relay lists/URL normalization |
| [`crates/bitchat-ffi/src/crypto.rs`](../crates/bitchat-ffi/src/crypto.rs) | Noise & Signatures | `NoiseSession` (`new_xx`, `new_ik`, handshake steps, `encrypt`/`decrypt`, `handshake_hash`, `needs_renegotiation`, `is_expired`), one-way Noise `X` (`crypto_noise_seal_one_way_x` / `open`), X25519 & Ed25519 keygen/derive/sign/verify, `crypto_sign_packet`, `crypto_verify_packet_signature`, `crypto_verify_announcement_binding`, and `crypto_is_qr_timestamp_fresh` |
| [`crates/bitchat-ffi/src/protocol.rs`](../crates/bitchat-ffi/src/protocol.rs) | Mesh Routing & Sync | `MeshTopologyGraph`, `RelayEngine`, `GossipSyncEngine`, `MessageRouter`, plus standalone helpers (`protocol_is_timestamp_within_standard_skew`, `protocol_adaptive_relay_probability`, `protocol_is_gossip_syncable_type`, `protocol_transport_can_carry_content`, `protocol_select_receipt_transport`) |

---

## 3. Android Wrapper & Integration (`bitchat-android`)

### Vendored Bundle Layout

Running `./scripts/rebuild-android-in-container.sh` (see [BINARY_PROVENANCE.md](BINARY_PROVENANCE.md)) produces a deterministic bundle under `dist/android/`:

```text
dist/android/
├── PROVENANCE.json
├── SHA256SUMS
├── jniLibs/
│   ├── arm64-v8a/libbitchat_core.so      # 16 KiB ELF PT_LOAD aligned
│   ├── armeabi-v7a/libbitchat_core.so    # 16 KiB ELF PT_LOAD aligned
│   ├── x86/libbitchat_core.so            # 16 KiB ELF PT_LOAD aligned
│   └── x86_64/libbitchat_core.so         # 16 KiB ELF PT_LOAD aligned
└── src/main/kotlin/com/bitchat/core/
    └── bitchat_core.kt
```

### Leaf Gradle Module (`:core:bitchat-core`)

In `bitchat-android`, `bitchat-core` is vendored as an isolated leaf Android library module (`:core:bitchat-core`) with **zero project dependencies**, consumed by `:core:domain` and `:core:mesh`:

```kotlin
dependencies {
    // JNA >= 5.17.0 is REQUIRED for Android 15+ 16 KiB page-size compatibility
    // (earlier versions such as 5.14.0 ship 4 KiB-aligned x86_64/libjnidispatch.so).
    implementation("net.java.dev.jna:jna:5.17.0@aar")
    testImplementation("net.java.dev.jna:jna:5.17.0")
}
```

### Android 15+ 16 KiB Page-Size Compatibility

Android 15+ devices with 16 KiB memory pages require **every** 64-bit shared library (`arm64-v8a` and `x86_64`) in an APK/AAB to meet two requirements:
1. **ELF `PT_LOAD` alignment `>= 0x4000` (16,384 bytes)** with `(Offset % 0x4000) == (VirtAddr % 0x4000)`:
   - `bitchat-core` links all Android ABIs with `-Wl,-z,max-page-size=16384`, verified automatically by `scripts/verify-artifacts.sh android` via `readelf`.
   - Consuming Gradle modules must pin **`net.java.dev.jna:jna:5.17.0@aar` or newer** so JNA's bundled `libjnidispatch.so` is also 16 KiB aligned on both `arm64-v8a` and `x86_64`.
2. **Uncompressed (`Stored`) ZIP entry aligned to a 16 KiB file offset** (default in AGP 8.5+ with `jniLibs.useLegacyPackaging = false`).

### Host JVM / Robolectric Unit Testing

Android local unit tests (`testDebugUnitTest`) execute on the host JVM (Linux/macOS) rather than Android Bionic. `:core:bitchat-core` therefore loads a host-compiled `libbitchat_core.so`/`.dylib` (e.g., via `test-native/linux-x86-64/` or `-Djna.library.path`) so `./gradlew testDebugUnitTest` exercises the real Rust implementation directly through JNA without mocks.

### Kotlin Usage Example

```kotlin
import com.bitchat.core.*

val alice = cryptoGenerateX25519Keypair()
val bob = cryptoGenerateX25519Keypair()
val t0 = System.currentTimeMillis().toULong()

NoiseSession.newXx(
    role = NoiseRole.INITIATOR,
    localStaticPrivateKey = alice.privateKey,
    expectedRemotePeerId = shortPeerIdBytes(bob.publicKey),
    nowMs = t0,
).use { session ->
    val m1: ByteArray = session.startHandshake(t0)
    // Transmit m1 over BLE, feed m2 back via session.processHandshakeMessage(...)
}
```

### Thin Kotlin Façade Pattern

Existing Android protocol classes (`BinaryProtocol`, `MessagePadding`, `BitchatMessage`, `IdentityAnnouncement`, `NoiseSession`, `NoiseEncryptionService`, `NostrCrypto`, `NostrEvent`, `Nip44v2`, `NostrEmbeddedBitChat`, `MeshGraphService`, `RoutePlanner`, `PacketRelayManager`, etc.) stay in place as thin façades delegating to `com.bitchat.core.*`, keeping Android Keystore, persistence, BLE, and UI contracts intact.

---

## 4. iOS & macOS Wrapper & Integration (`bitchat-ios`)

### SwiftPM Package & XCFramework Layout

Running `./scripts/build-apple.sh` on macOS (see [BINARY_PROVENANCE.md](BINARY_PROVENANCE.md)) produces a self-contained local Swift Package under `dist/apple/BitChatCore/`:

```text
dist/apple/BitChatCore/
├── Package.swift                                  # iOS 17+ / macOS 14+, Swift 6 strict concurrency
├── Sources/BitChatCore/
│   └── BitChatCore.swift                          # UniFFI Swift wrapper
├── Headers/
│   ├── BitChatCoreFFI.h                           # C FFI header
│   └── module.modulemap
└── Frameworks/
    └── BitChatCoreFFI.xcframework/
        ├── ios-arm64/                             # Physical iOS devices
        ├── ios-arm64_x86_64-simulator/            # Apple Silicon + Intel iOS Simulators
        └── macos-arm64_x86_64/                    # Universal macOS
```

### Apple Integration Highlights

- **Swift 6 Strict Concurrency:** [`bindings/swift/Package.swift`](../bindings/swift/Package.swift) compiles `BitChatCore` with `-strict-concurrency=complete`, enforced on every PR by CI's `verify-swift-bindings` job.
- **Zero Static Symbol Collisions:** Pure-Rust `k256` and the ban on `secp256k1-sys` / `openssl-sys` ensure `BitChatCoreFFI.xcframework` links cleanly alongside `BitSecp256k1` and `Arti`.
- **Notification Service Extension (NSE) Safe:** No background threads, no async runtime, and a `< 5 MiB` binary ceiling preserve the 24 MiB iOS NSE memory budget.
- **Thin Swift Façade Pattern:** `bitchat-ios` imports `localPackages/BitChatCore` from `BitFoundation` and delegates framing, codecs, Noise, Nostr, and routing to `BitChatCore`.

### Swift Usage Example

```swift
import BitChatCore
import Foundation

let alice = try cryptoGenerateX25519Keypair()
let bob = try cryptoGenerateX25519Keypair()
let t0 = UInt64(Date().timeIntervalSince1970 * 1000)

let session = try NoiseSession.newXx(
    role: .initiator,
    localStaticPrivateKey: alice.privateKey,
    expectedRemotePeerId: shortPeerIdBytes(publicKey: bob.publicKey),
    nowMs: t0
)
let m1: Data = try session.startHandshake(nowMs: t0)
```

---

## 5. Adding or Updating an FFI API

When exposing a new function, type, or stateful object across the FFI boundary:

1. Implement and test the core logic inside `bitchat-{wire,nostr,crypto,protocol}` (pure, Sans-I/O, explicit clock).
2. Add thin UniFFI conversion types and `#[uniffi::export]` wrappers in `crates/bitchat-ffi/src/`.
3. Generate fresh Swift and Kotlin bindings into `bindings/` and review the diff against the golden snapshots:
   ```sh
   python3 tests/test_golden_bindings.py
   ```
4. Once the FFI diff looks intentional, refresh the checked-in golden snapshots under `tests/golden_bindings/`:
   ```sh
   python3 tests/test_golden_bindings.py --update
   ```
   This updates:
   - `tests/golden_bindings/swift/BitChatCore.swift`
   - `tests/golden_bindings/swift/BitChatCoreFFI.h` and `module.modulemap`
   - `tests/golden_bindings/android/bitchat_core.kt`
5. Add end-to-end coverage in [`tests/e2e_ffi_python.py`](../tests/e2e_ffi_python.py) (and [`tests/e2e_ffi_swift.swift`](../tests/e2e_ffi_swift.swift) / [`tests/e2e_ffi_kotlin.kt`](../tests/e2e_ffi_kotlin.kt) when adding major surface area).
6. Run `./scripts/test-all.sh`, which regenerates `bindings/` on the fly and verifies byte-for-byte parity with `tests/golden_bindings/`.

---

## 6. Standalone Cross-Language FFI E2E Tests

Every PR compiles and executes the real C-ABI across three host languages with zero mobile SDK or emulator dependencies:

| Language / Check | Test Driver | What CI Verifies |
|---|---|---|
| **Golden Bindings Diff** | [`tests/test_golden_bindings.py`](../tests/test_golden_bindings.py) | Regenerates Swift & Kotlin bindings into gitignored `bindings/` and diffs all 4 outputs byte-for-byte against checked-in snapshots in [`tests/golden_bindings/`](../tests/golden_bindings). |
| **Python 3** | [`tests/e2e_ffi_python.py`](../tests/e2e_ffi_python.py) | Dynamically generates Python UniFFI bindings from `libbitchat_core.{so,dylib}` on Linux & macOS and runs end-to-end protocol flows (framing, Noise XX + replay protection, NIP-44/NIP-17, source routing, relay, gossip sync, `MessageRouter`). |
| **Swift 6** | [`tests/e2e_ffi_swift.swift`](../tests/e2e_ffi_swift.swift) | Generates Swift bindings on the fly, compiles `BitChatCore.swift` + smoke driver via `swiftc -strict-concurrency=complete` on macOS, and executes live C-ABI calls. |
| **Kotlin / JVM** | [`tests/e2e_ffi_kotlin.kt`](../tests/e2e_ffi_kotlin.kt) | Generates Kotlin bindings on the fly, compiles `bitchat_core.kt` + smoke driver via `kotlinc` + JNA on Linux, and executes live C-ABI calls via `java -Djna.library.path=...`. |
