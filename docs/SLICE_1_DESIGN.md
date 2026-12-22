# Slice 1 Design: `bitchat-wire` + UniFFI Vendored Core

> **Historical Design Record:** This document records the initial Slice 1 architecture and iOS/Android wire-format audit. All five slices (`bitchat-wire`, `bitchat-nostr`, `bitchat-crypto`, `bitchat-protocol`, and `bitchat-ffi`) are now implemented—see [ARCHITECTURE.md](ARCHITECTURE.md), [WIRE_AND_PROTOCOL.md](WIRE_AND_PROTOCOL.md), and [FFI_AND_WRAPPERS.md](FFI_AND_WRAPPERS.md) for current full-scope documentation.

## Goal

Prove the shared Rust + UniFFI pipeline end-to-end across `bitchat-ios` and `bitchat-android` on the lowest-risk, highest-leverage boundary: **outer binary packet framing, compression, PKCS#7 padding, payload admission limits, signing preimages, and sync packet IDs**.

All logic in Slice 1 is **pure, synchronous, and Sans-I/O** (zero Tokio runtime, zero OS/network/keychain dependencies), making it safe for iOS Notification Service Extensions (24 MiB ceiling), Wear OS, Swift 6 strict concurrency (`-strict-concurrency=complete`), and Kotlin coroutines.

---

## Reconciled iOS / Android Divergences

Auditing `bitchat-ios/localPackages/BitFoundation` against `bitchat-android/app/.../protocol` revealed eight concrete divergences that Slice 1 resolves:

| Area | `bitchat-ios` today | `bitchat-android` today | `bitchat-core` resolution |
|---|---|---|---|
| **MessageType registry** | 17 types (`0x01`–`0x2C`, including `courierEnvelope`, `boardPost`, `prekeyBundle`, `groupMessage`, `ping`/`pong`, `nostrCarrier`, `announceV2`) | 9 enum cases + 7 hardcoded raw bytes in `PacketPayloadLimits` (missing `0x2C`) | Single canonical 17-type `MessageType` registry; outer packet preserves raw `u8` so unknown future types still decode |
| **`isRSR` flag (`0x10`)** | Preserved on decode/relay; cleared in signing preimage | Ignored (silently dropped on relay!) | Preserved on `BitchatPacket.is_rsr`, cleared in signing preimage |
| **Wire padding blocks** | 256-byte stride `[256..2048]` (`dataSize <= blockSize`) | Legacy `[256, 512, 1024, 2048]` (`dataSize + 16 <= blockSize`) | Canonical 256-byte stride on encode (100% compatible with Android PKCS#7 `unpad`) |
| **Signing preimages** | Legacy `signingBlockSize` + dual verification (`signingPreimagesForVerification` accepts iOS 2.0/2.1 wire-padded signatures too) | Single legacy preimage | Exposes both `encode_packet_for_signing()` and `signing_preimages_for_verification()` |
| **Trailing bytes on decode** | Strict `offset == validCount` (required for reliable unpad fallback) | Only checks `raw.size >= expectedSize` | Strict `offset == valid_len` before unpad retry |
| **Media payload cap & deflate ratio** | `MAX_FRAMED_FILE_BYTES` (~1.18 MiB) + `32x` media deflate ratio | `10_485_760` (10 MiB) + `1032x` media deflate ratio | Canonical strict `DecodeLimits::canonical()` by default + explicit `DecodeLimits::android_compat()` for gradual Android test transition |
| **DEFLATE decode** | Raw DEFLATE (RFC 1951) | Raw DEFLATE + legacy RFC 1950 zlib fallback + strict EOF/no-trailing-bytes | Raw DEFLATE encode; strict exact-size/EOF/no-trailing-bytes decode with RFC 1950 fallback |
| **`shouldCompress` heuristic** | 256-byte entropy probe for `100..512`, full `<231` scan for `>=512` | Full `< 0.9 * min(len, 256)` scan | Canonical iOS heuristic; `WirePayloadEncoding` preserves originator bytes on decode/verify/relay |

---

## UniFFI Surface (`crates/bitchat-ffi`)

All exported types are immutable value records/enums (`Sendable` in Swift 6, `data class`/sealed classes in Kotlin):

* **Types:** `BitchatPacket`, `WirePayloadEncoding`, `FrameLengthCheck`, `DecodeLimits`, `WireError`
* **Functions:**
  * `encode_packet(packet, padding)` / `decode_packet(data)` / `decode_packet_with_limits(data, limits)`
  * `expected_frame_length(data)`
  * `encode_packet_for_signing(packet)` / `signing_preimages_for_verification(packet)`
  * `compute_packet_id(packet)` / `retained_payload_bytes(packet)`
  * `canonical_decode_limits()` / `android_compat_decode_limits()`
  * `max_payload_bytes_for_type(type)` / `max_frame_bytes_for_type(type)` / `max_deflate_ratio_for_type(type)`
  * `optimal_wire_block_size(size)` / `signing_block_size(size)` / `pad_pkcs7(data, target)` / `unpad_pkcs7(data)`
  * `message_type_description(type)` / `core_version()`

---

## Vendoring & Provenance Workflow

Modeled directly on `bitchat-ios/docs/ARTI-BINARY-PROVENANCE.md` and `bitchat-android/tools/arti-build/README.md`:

1. **Apple (`bitchat-ios`):**
   * Run `./scripts/build-apple.sh` on macOS (pinned Rust toolchain, normalized `libtool -static -D`, generated UniFFI Swift bindings + `BitChatCoreFFI.xcframework` + `SHA256SUMS`).
   * Copy `bindings/swift/` into `bitchat-ios/localPackages/BitChatCore` and wire `BitFoundation`'s `BinaryProtocol`, `BitchatPacket`, `MessagePadding`, and `PacketPayloadLimits` as thin adapters over `BitChatCore`.
2. **Android (`bitchat-android`):**
   * Run `./scripts/build-android.sh` (pinned Linux container + `cargo-ndk` + `SOURCE_DATE_EPOCH` + 16 KiB ELF load-segment check + `SHA256SUMS`).
   * Vendor `libbitchat_core.so` into `app/src/main/jniLibs/<abi>/` and generated `com/bitchat/core/bitchat_core.kt` into `app/src/main/java/com/bitchat/core/`, with `net.java.dev.jna:jna:<16KiB-aligned-version>@aar` in `app/build.gradle.kts`.
   * Keep existing `BinaryProtocol.kt` / `BitchatPacket` / `MessagePadding.kt` / `PacketPayloadLimits.kt` as thin façades so `./gradlew clientRewriteContractTest` passes unchanged.
