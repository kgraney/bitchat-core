# BitChat Core Binary Provenance & Reproducible Packaging

This document describes how vendored native artifacts for `bitchat-android` and `bitchat-ios` are built reproducibly from `bitchat-core`, verified, and audited—mirroring upstream BitChat's Arti provenance standards (`bitchat-ios/docs/ARTI-BINARY-PROVENANCE.md` and `bitchat-android/tools/arti-build/README.md`).

---

## Source Inputs

- Workspace manifest & lockfile: [Cargo.toml](../Cargo.toml), [Cargo.lock](../Cargo.lock)
- Crates: `crates/bitchat-{wire,nostr,crypto,protocol,ffi}`
- Android pinned container & toolchain: [packaging/android/Dockerfile](../packaging/android/Dockerfile), [packaging/android/TOOLCHAIN.env](../packaging/android/TOOLCHAIN.env)
- Build & verification scripts:
  - [scripts/rebuild-android-in-container.sh](../scripts/rebuild-android-in-container.sh)
  - [scripts/build-android.sh](../scripts/build-android.sh)
  - [scripts/build-apple.sh](../scripts/build-apple.sh)
  - [scripts/verify-artifacts.sh](../scripts/verify-artifacts.sh)

---

## Rebuilding Android Artifacts (Linux / macOS with Docker)

```sh
./scripts/rebuild-android-in-container.sh
```

This runs inside the pinned `rust:1.100.1-slim-bookworm` container (pinned by OCI digest) with SHA-256-verified Android NDK `r27d` (`27.3.13750724`) and `cargo-ndk 4.1.2`:
- Compiles `libbitchat_core.so` (`--locked --release`) for `arm64-v8a`, `armeabi-v7a`, `x86_64`, and `x86` targeting Android API 26+.
- Remaps all workspace/home/cargo/rustup paths, disables non-deterministic ELF `--build-id`, and links Android JNI libraries with Android packed dynamic relocations (`-Wl,--pack-dyn-relocs=android`, API 23+) and `lld` identical code folding (`-Wl,--icf=all`).
- Enforces **16 KiB ELF `LOAD` segment alignment (`>= 0x4000`)** on `arm64-v8a` and `x86_64` (Android 15+ Play Store requirement; see [FFI_AND_WRAPPERS.md](FFI_AND_WRAPPERS.md) for matching `jna >= 5.17.0` requirements on the consuming Android module) and a **10 MiB per-ABI** binary size ceiling (`scripts/verify-artifacts.sh android`).
- Verifies freshly generated Kotlin bindings match the checked-in golden snapshot (`tests/golden_bindings/android/bitchat_core.kt`) with zero diff.
- Verifies zero host-specific paths (`/Users/`, `/home/`, `C:\Users\`) exist in any `.so`.
- Emits `dist/android/{jniLibs,src,PROVENANCE.json,SHA256SUMS}` and deterministic tarball `dist/bitchat-core-android.tar.gz`.

---

## Rebuilding Apple XCFramework (macOS with Xcode)

```sh
rustup target add \
  aarch64-apple-ios \
  aarch64-apple-ios-sim \
  x86_64-apple-ios \
  aarch64-apple-darwin \
  x86_64-apple-darwin

./scripts/build-apple.sh
```

This:
- Compiles `libbitchat_core.a` (`--locked --release`) for all 5 Apple targets with path remapping and `ZERO_AR_DATE=1`.
- Normalizes every archive deterministically with `xcrun libtool -static -D` before `lipo` and `xcodebuild -create-xcframework`.
- Verifies freshly generated `BitChatCore.swift`, `BitChatCoreFFI.h`, and `module.modulemap` match their checked-in golden snapshots under `tests/golden_bindings/swift/` with zero diff.
- Verifies all 3 XCFramework target platforms (`ios-arm64`, `ios-arm64_x86_64-simulator`, `macos-arm64_x86_64`), zero host-path leakage, and zero non-FFI global symbol leakage (`_uniffi_bitchat_core_*` / `_ffi_bitchat_core_*` only).
- Emits `dist/apple/{BitChatCore,PROVENANCE.json,SHA256SUMS}` and `dist/bitchat-core-apple.tar.gz`.

---

## Verifying Generated Artifacts

To re-verify checksums, provenance metadata, host-path isolation, and ELF/XCFramework structure against any built or downloaded `dist/` bundle:

```sh
./scripts/verify-artifacts.sh android
./scripts/verify-artifacts.sh apple
```

---

## GitHub Actions Release Pipeline

[release-artifacts.yml](../.github/workflows/release-artifacts.yml) builds and verifies the Android bundle on `v*` tags, manual dispatch, and packaging PRs:
1. **`build-android` (`ubuntu-latest`)**: Runs `./scripts/rebuild-android-in-container.sh` and uploads `bitchat-core-android.tar.gz`, `SHA256SUMS`, and `PROVENANCE.json`.
2. **`build-apple` (`macos-latest`)**, commented out for now: Runs `./scripts/build-apple.sh`, validates the generated SwiftPM package via `swift build` on macOS, and uploads `bitchat-core-apple.tar.gz`, `SHA256SUMS`, and `PROVENANCE.json`.
3. **`publish-release` (`v*` tags only)**: Publishes the verified Android bundle and checksums to the GitHub Release (and the Apple bundle once `build-apple` is turned back on).
