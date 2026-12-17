# bitchat-core

Shared Rust protocol core for `bitchat-ios` and `bitchat-android`, exported via **UniFFI** as vendored native artifacts (`BitChatCoreFFI.xcframework` + `libbitchat_core.so`) with deterministic build provenance.

## Current Scope (Slice 1)

- `crates/bitchat-wire`: Pure, synchronous, Sans-I/O implementation of:
  - Canonical `MessageType` registry (`0x01`–`0x2C`)
  - Outer v1/v2 `BinaryProtocol` framing, `WirePayloadEncoding` preservation, and `expected_frame_length`
  - PKCS#7 block padding (256-byte wire stride + legacy signing block sizes + dual verification preimages)
  - Raw-DEFLATE compression + strict exact-length decompression (with RFC 1950 zlib fallback)
  - Per-type payload & expansion-ratio admission limits (`DecodeLimits::canonical()` + `DecodeLimits::android_compat()`)
  - Deterministic 16-byte sync packet IDs (`SHA-256`)
- `crates/bitchat-ffi`: Thin UniFFI facade exporting Swift and Kotlin bindings.
- `spec/wire-format-test-vectors.json`: Shared cross-platform golden vectors replayed by `cargo test`.

See [docs/SLICE_1_DESIGN.md](docs/SLICE_1_DESIGN.md) for the full design and reconciled iOS/Android divergences.

## Quickstart

```sh
# Run all unit tests + iOS & Android golden vector suites
cargo test

# Generate Swift & Kotlin bindings from the local host library
./scripts/generate-bindings.sh

# Build vendored Apple XCFramework (macOS + Xcode)
./scripts/build-apple.sh

# Build vendored Android JNI libraries (requires cargo-ndk + Android NDK)
./scripts/build-android.sh
```
