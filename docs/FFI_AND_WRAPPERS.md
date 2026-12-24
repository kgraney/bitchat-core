# UniFFI Bridge & Platform Wrappers (iOS & Android)

`bitchat-core` exposes its Rust API to Swift (`bitchat-ios`), Kotlin (`bitchat-android`), and Python (standalone C-ABI E2E testing) via **UniFFI 0.33** ([`crates/bitchat-ffi`](../crates/bitchat-ffi)). Native binaries are distributed as reproducible vendored artifacts so iOS and Android contributors do **not** need a Rust toolchain installed to build or test the mobile apps.

## Contents

- [1. How the UniFFI Boundary Works](#1-how-the-uniffi-boundary-works)
- [2. Exported API Surface (14 Modules, 51 Stateful Objects)](#2-exported-api-surface-14-modules-51-stateful-objects)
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
- **Binding Configuration ([`crates/bitchat-ffi/uniffi.toml`](../crates/bitchat-ffi/uniffi.toml)):**
  - **Swift:** Module `BitChatCore` wrapping C module `BitChatCoreFFI` (`BitChatCoreFFI.h` + `module.modulemap`).
  - **Kotlin:** Package `com.bitchat.core`, loading native library `"bitchat_core"` via JNA.
- **On-the-Fly Generation & Golden Snapshots:**
  - `./scripts/generate-bindings.sh` generates Swift and Kotlin bindings on the fly under `bindings/` (excluded by `.gitignore`; only the hand-written [`bindings/swift/Package.swift`](../bindings/swift/Package.swift) manifest is tracked under `bindings/`).
  - Checked-in golden snapshots live under [`tests/golden_bindings/`](../tests/golden_bindings) and are diffed byte-for-byte against freshly generated outputs by [`tests/test_golden_bindings.py`](../tests/test_golden_bindings.py) so every FFI surface change is intentional and reviewable.

---

## 2. Exported API Surface (14 Modules, 51 Stateful Objects)

| FFI Source Module | Domain | Stateful `uniffi::Object` Handles | Key Stateless Functions & Value Types |
|---|---|---|---|
| [`crates/bitchat-ffi/src/lib.rs`](../crates/bitchat-ffi/src/lib.rs) | Wire Framing & Codecs | `FragmentReassembler`, `VoiceBurstPacketizer` (2) | `encode_packet`, `decode_packet*`, `expected_frame_length`, signing preimages, `compute_packet_id`, padding, `DecodeLimits`, `PeerCapabilities`, `SyncTypeFlags` helpers (`sync_type_flags_*`), `PeerID`/fingerprint helpers, inner TLV codecs (`FilePacket` incl. empty `CONTENT` & linear split reassembly), GCS filters, `MeshPing`, `VoiceBurst` (strict length validation), `CourierEnvelope`, `PrekeyBundle`, `AnnounceV2`, `NostrCarrier`, reactions/stable IDs/remote media descriptors, Cashu V3/V4 decoder (`cashu_decode_token`, `cashu_bare_token`) |
| [`crates/bitchat-ffi/src/crypto.rs`](../crates/bitchat-ffi/src/crypto.rs) | Noise, Signatures, Media & Channels | `NoiseSession`, `NoiseSessionManager`, `EarlyCiphertextBuffer`, `QrVerificationSession`, `ChannelEncryptionStore` (5) | One-way Noise `X` (`crypto_noise_seal_one_way_x` / `open`), X25519 & Ed25519 keygen/derive/sign/verify, `crypto_sign_packet`, `crypto_verify_packet_signature`, `crypto_verify_announcement_binding`, QR & challenge/response verification, Blossom AES-256-GCM remote media (`crypto_seal_remote_media` / `open`), courier tags, peer ID rotation & recognition tag blocks, prekey verification, channel key packet codec |
| [`crates/bitchat-ffi/src/nostr.rs`](../crates/bitchat-ffi/src/nostr.rs) | Nostr Crypto, Builders, Blossom & Interop | `VerifiedEventFilter`, `PlaceFeedDeletionTracker`, `NostrEventDeduplicator`, `NostrPeerInteropState`, `DmRelayListRetrySchedule`, `DmRelayListResolverState`, `BlossomServerPool` (7) | secp256k1/BIP-340 Schnorr, strict BIP-173 Bech32, NIP-01/13/17/44/59, adaptive PoW budgets, full Nostr event builders (`nostr_create_geohash_text_note`, `nostr_create_geohash_reaction_event`, `nostr_create_delete_event`, `nostr_create_ephemeral_geohash_event_with_pow`, `nostr_create_bridge_{mesh,presence}_event`, `nostr_create_courier_drop_event`), configurable legacy `v2:`, single-rumor paired NIP-17 self-copies, GeoDM conversation keys, `bitchat1:` embedded packets & group embeds, geohash math, relay/HTTPS URL hardening, Place Feed codecs & organizer, Blossom BUD-01/02/11 auth, DM timestamp/reconnect policies, `nostr_missed_inbox_relays` |
| [`crates/bitchat-ffi/src/place_feed.rs`](../crates/bitchat-ffi/src/place_feed.rs) | Place Feed Session Engine | `PlaceFeedSession` (1) | `place_feed_compute_cells`, bounded 500-post / 200-reply timeline state machine, multi-backing-event reaction deletion & flood-safe eviction, NIP-09 pending deletions, NIP-40 expiry tombstones, missing-target fetch budgets (`100`/`300`), `#e` deletion watch (`250`), cached-root gateway forwarding, optimistic echoes, reaction toggle planning, and own-post engagement notifications |
| [`crates/bitchat-ffi/src/dm_pipeline.rs`](../crates/bitchat-ffi/src/dm_pipeline.rs) | Nostr DM Pipeline & Contacts | `StandardRumorClock` (1) | Verify-before-dedup `nostr_dm_preflight_and_decrypt`, `nostr_dm_classify_decrypted` (Account/Geohash isolation, `bitchat-wire` hint, self-copy & `PrivateFile` validation), `nostr_dm_plan_outbound_{dm,control}`, wire-mode capability predicates, canonical contact/alias folding (`contact_resolve`, `contact_canonical_conversation_id`, strict BIP-173 `contact_nostr_pubkey_hex_strict`), and `contact_order_private_message_ids_by_arrival` |
| [`crates/bitchat-ffi/src/protocol.rs`](../crates/bitchat-ffi/src/protocol.rs) | Mesh Routing, Sync, Spam & Security | `MeshTopologyGraph`, `RelayEngine`, `PacketDeduplicator`, `GossipSyncEngine`, `MessageRouter`, `SpamFilter`, `LinkAuthState`, `NoiseRateLimiter`, `PeerStateCoordinatorState`, `MeshPeerRegistry` (10) | Skew/TTL/relay/sync/receipt/outbox helpers, 3-pass fail-closed `protocol_validate_restored_gossip_archive`, spam text normalization/trigrams/alignment, dual-preimage `AnnouncementPreflight`, HSTS private-media send policy & transfer framing, IRC slash-command parser & autocomplete |
| [`crates/bitchat-ffi/src/chat_text.rs`](../crates/bitchat-ffi/src/chat_text.rs) | Live Voice, Nicknames, Rich-Text, Reactions & Composer | `LiveVoiceReassembler` (1) | `live_voice_burst_id_from_filename` & rate/freshness helpers, `nickname_*` (visibility cleaning, double-NFC canonicalization, impersonation-proof disambiguation, group member selectors, grapheme-safe UTF-8/UTF-16 truncation), `rich_text_*` (linear-time `@mention`/`#geohash`/`#hashtag`/safe-URL tokenizer & channel attention classifier), `interaction_*` (odd-parity reactions, removal/notification policy, quoted-reply resolution with Cashu redaction), and `composer_*` (UTF-16 mid-string mention queries, stable prefix-first ranking, `is_chosen` command suggestions) |
| [`crates/bitchat-ffi/src/groups.rs`](../crates/bitchat-ffi/src/groups.rs) | Groups & Crews | `GroupRegistry`, `GroupInboxBuffer`, `GroupOutboxQueue`, `GroupKeyDeliveryTracker`, `CrewRadarState`, `GroupMeshResendTracker` (6) | Group TLV/roster/envelope codecs, Crew location & check-in codecs, `crew_relative_vector`, `group_should_include_nostr_binding`, dual-signed `CrewInvite` codecs, group message sealing/opening/preimages, Nostr binding, state signing/verification/epoch transition evaluation, key-sync signing/verification, delivery content validation & initial status |
| [`crates/bitchat-ffi/src/bridge.rs`](../crates/bitchat-ffi/src/bridge.rs) | Internet Bridge & Gateway | `BoundedIdSet`, `BoundedRateTracker`, `TokenBucketLimiter`, `CarrierRelayState`, `BridgeTimelineTracker`, `GatewaySession`, `BridgeSession` (7) | Geohash/bridge cell canonicalization, `BridgeOutboundPolicy`, carrier/gateway freshness & NIP-40 expiration, gateway structure validation, bridge event classification, and two-phase verified-first `#r` rendezvous admission (`verify_rendezvous_event` / `admit_verified_rendezvous_event`) |
| [`crates/bitchat-ffi/src/favorites.rs`](../crates/bitchat-ffi/src/favorites.rs) | Favorites & Friend Invites | `FavoritesStore`, `NostrPeerRouteStore`, `FavoriteNotificationQueue` (3) | Signed friend-invite creation, URLs & parsing, `[FAVORITED]` / `[UNFAVORITED]` control encoding, Ed25519 binding signatures, inbound favorite-control admission (`nostr_evaluate_inbound_favorite_control`), route-exchange evaluation |
| [`crates/bitchat-ffi/src/relay_admission.rs`](../crates/bitchat-ffi/src/relay_admission.rs) | NIP-01 Relay Admission & Geo-Relay Directory | `RelayInboundAdmissionGate` (1) | `nostr_filter_to_json`, `nostr_filter_matches`, `nostr_encode_client_{event,req,close}`, `nostr_parse_relay_message`, `nostr_closed_should_keep_subscription`, forged-signature relay quarantine, strict anti-eclipse geo-relay directory CSV validation & 3-day hold (`nostr_decide_remote_relay_directory_csv`, `nostr_relay_directory_hold_elapsed`) |
| [`crates/bitchat-ffi/src/relay_reliability.rs`](../crates/bitchat-ffi/src/relay_reliability.rs) | Nostr Relay Reliability & Tor Pools | `TorFailureWaveTracker`, `PublishConfirmationTracker`, `RelayEoseRegistry`, `PendingEventQueue`, `PendingGiftWrapTracker` (5) | Tor `RelayPoolKey` & isolation-context resolvers (`nostr_resolve_{event,filter}_isolation_context`, `nostr_relay_pool_pipeline_key`), `nostr_filter_allowed_relays`, jittered `nostr_relay_backoff_interval`, permanent-error classification, `nostr_effective_reconnect_delay_ms`, `nostr_stalled_tor_restart_cooldown_ms` |
| [`crates/bitchat-ffi/src/privacy.rs`](../crates/bitchat-ffi/src/privacy.rs) | Geohash Privacy, Remote Media & `PrivacyMode` | `LiveLocationAccessPolicy` (1) | Passive sampling & presence precision filters, `privacy_should_warn_share_precision`, `privacy_generate_opaque_subscription_id`, `privacy_plan_live_subscription_revocation`, PRV-1 `privacy_effective_policy`, `privacy_should_wipe_on_transition`, `privacy_panic_wipe_next_mode`, `privacy_remote_media_allows_{rendering,auto_fetch}` |
| [`crates/bitchat-ffi/src/vouch.rs`](../crates/bitchat-ffi/src/vouch.rs) | 1-Hop Vouching & Feed Author Trust | `VouchStore` (1) | `vouch_signing_preimage`, `vouch_is_expired`, `vouch_{encode,decode}_attestation`, `vouch_{encode,decode}_attestation_list`, `vouch_{sign,verify}_attestation`, `vouch_resolve_feed_author_trust` |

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

In `bitchat-android`, `bitchat-core` is vendored as an isolated leaf Android library module (`:core:bitchat-core`) with **zero project dependencies**, consumed by `:core:domain`, `:core:mesh`, and `:app` (which also displays the vendored `git_commit` from `PROVENANCE.json` via `BitchatCoreBuildInfo`):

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

Android local unit tests (`testDebugUnitTest`) execute on the host JVM (Linux/macOS) rather than Android Bionic. `:core:bitchat-core` therefore loads a host-compiled `libbitchat_core.so`/`.dylib` (via `test-native/linux-x86-64/` or `-Djna.library.path`) so `./gradlew testDebugUnitTest` exercises the real Rust implementation directly through JNA without mocks.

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

Existing Android classes (`BinaryProtocol`, `NoiseSession`, `NoiseChannelEncryption`, `AuthenticatedPeerStateCoordinator`, `PrivateMediaTransferPreparer`, `NostrCrypto`, `NostrProtocol`, `NostrEvent`, `NostrFilter`, `NostrRequest`, `NostrRelayManager`, `RelayDirectory`, `NostrEventDeduplicator`, `NostrPeerInteropStore`, `DmRelayListResolver`, `FavoritesPersistenceService`, `PrivacyModeManager`, `GeohashNostrPrivacyPolicy`, `PlaceFeedManager`, `GroupCrypto`, `GroupInbox`, `GroupOutbox`, `CrewRadarStore`, `GroupMessageDelivery`, `BridgeEngine`, `SpamFilter`, `CashuTokenDecoder`, `CommandProcessor`, etc.) remain thin façades delegating pure logic and state reduction to `com.bitchat.core.*`, while Android retains Keystore/file persistence, BLE/WebSocket I/O, coroutine timers, and Compose UI.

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
- **Thin Swift Façade Pattern:** `bitchat-ios` imports `localPackages/BitChatCore` from `BitFoundation` and delegates framing, codecs, cryptography, Nostr, and protocol state machines to `BitChatCore`.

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
| **Python 3** | [`tests/e2e_ffi_python.py`](../tests/e2e_ffi_python.py) | Dynamically generates Python UniFFI bindings from `libbitchat_core.{so,dylib}` on Linux & macOS and runs end-to-end protocol flows across framing, Noise, Nostr, routing, relay, gossip sync, and `MessageRouter`. |
| **Swift 6** | [`tests/e2e_ffi_swift.swift`](../tests/e2e_ffi_swift.swift) | Generates Swift bindings on the fly, compiles `BitChatCore.swift` + smoke driver via `swiftc -strict-concurrency=complete` on macOS, and executes live C-ABI calls. |
| **Kotlin / JVM** | [`tests/e2e_ffi_kotlin.kt`](../tests/e2e_ffi_kotlin.kt) | Generates Kotlin bindings on the fly, compiles `bitchat_core.kt` + smoke driver via `kotlinc` + JNA on Linux, and executes live C-ABI calls via `java -Djna.library.path=...`. |
