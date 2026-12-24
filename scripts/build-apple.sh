#!/usr/bin/env bash
# Reproducible Apple XCFramework & SwiftPM package builder for vendoring into bitchat-ios.
# Mirrors bitchat-ios/docs/ARTI-BINARY-PROVENANCE.md conventions.
# Produces:
#   dist/apple/BitChatCore/Package.swift
#   dist/apple/BitChatCore/Sources/BitChatCore/BitChatCore.swift
#   dist/apple/BitChatCore/Frameworks/BitChatCoreFFI.xcframework
#   dist/apple/PROVENANCE.json
#   dist/apple/SHA256SUMS
#   dist/bitchat-core-apple.tar.gz
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "ERROR: build-apple.sh must run on macOS with Xcode installed." >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TARGETS=(
    aarch64-apple-ios
    aarch64-apple-ios-sim
    x86_64-apple-ios
    aarch64-apple-darwin
    x86_64-apple-darwin
)

export TZ=UTC
export LC_ALL=C.UTF-8
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1764460800}"
export CARGO_INCREMENTAL=0
export ZERO_AR_DATE=1

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"

# Note: rustc applies the LAST matching --remap-path-prefix rule, so put broader prefixes first.
export RUSTFLAGS="\
--remap-path-prefix=${HOME}=/userhome \
--remap-path-prefix=${ROOT_DIR}=/bitchat-core \
--remap-path-prefix=${CARGO_HOME_DIR}=/cargo \
--remap-path-prefix=${RUSTUP_HOME_DIR}=/rustup \
-C force-unwind-tables=no"

for target in "${TARGETS[@]}"; do
    echo "==> Building bitchat-ffi staticlib (fat LTO) for ${target}..."
    case "$target" in
        *-apple-ios*)
            IPHONEOS_DEPLOYMENT_TARGET=17.0 cargo rustc --locked --release -p bitchat-ffi --lib --crate-type staticlib --target "$target"
            ;;
        *-apple-darwin*)
            MACOSX_DEPLOYMENT_TARGET=14.0 cargo rustc --locked --release -p bitchat-ffi --lib --crate-type staticlib --target "$target"
            ;;
    esac
done

echo "==> Verifying generated Swift bindings & headers match golden snapshots..."
CHECK_SWIFT_DIR="$ROOT_DIR/target/uniffi-swift-check"
CHECK_SWIFT_HEADERS="$CHECK_SWIFT_DIR/Headers"
rm -rf "$CHECK_SWIFT_DIR"
mkdir -p "$CHECK_SWIFT_HEADERS"
cargo build --locked -p bitchat-ffi
cargo run --locked -p uniffi-bindgen -- generate \
    --library "$ROOT_DIR/target/debug/libbitchat_core.dylib" \
    --config "$ROOT_DIR/crates/bitchat-ffi/uniffi.toml" \
    --language swift \
    --out-dir "$CHECK_SWIFT_DIR"

diff -u "$ROOT_DIR/tests/golden_bindings/swift/BitChatCore.swift" "$CHECK_SWIFT_DIR/BitChatCore.swift"
diff -u "$ROOT_DIR/tests/golden_bindings/swift/BitChatCoreFFI.h" "$CHECK_SWIFT_DIR/BitChatCoreFFI.h"
diff -u "$ROOT_DIR/tests/golden_bindings/swift/module.modulemap" "$CHECK_SWIFT_DIR/BitChatCoreFFI.modulemap"

cp "$CHECK_SWIFT_DIR/BitChatCoreFFI.h" "$CHECK_SWIFT_HEADERS/BitChatCoreFFI.h"
cp "$CHECK_SWIFT_DIR/BitChatCoreFFI.modulemap" "$CHECK_SWIFT_HEADERS/module.modulemap"

WORK_DIR="$ROOT_DIR/target/xcframework-staging"
rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/ios-device" "$WORK_DIR/ios-sim" "$WORK_DIR/macos"

IOS_SDK_VER="$(xcrun --sdk iphoneos --show-sdk-version 2>/dev/null || echo 17.0)"
IOSSIM_SDK_VER="$(xcrun --sdk iphonesimulator --show-sdk-version 2>/dev/null || echo 17.0)"
MACOS_SDK_VER="$(xcrun --sdk macosx --show-sdk-version 2>/dev/null || echo 14.0)"

# Relink each per-arch static archive into a single relocatable object exporting ONLY
# BitChatCore's UniFFI C ABI symbols (`_uniffi_bitchat_core_*` and `_ffi_bitchat_core_*`).
# This localizes internal Rust runtime symbols (`_rust_eh_personality`, allocator hooks, etc.)
# so libbitchat_core.a can link alongside other Rust static libraries (e.g., libarti_bitchat.a)
# without duplicate-symbol errors, strips ~35 MiB of std DWARF, and normalizes archive metadata (-D).
strip_and_normalize() {
    local src="$1"
    local dst="$2"
    local arch="$3"
    local platform="$4"
    local min_ver="$5"
    local sdk_ver="$6"
    local reloc="${dst%.a}.reloc.o"

    xcrun ld -r \
        -arch "$arch" \
        -platform_version "$platform" "$min_ver" "$sdk_ver" \
        -exported_symbol '_uniffi_bitchat_core_*' \
        -exported_symbol '_ffi_bitchat_core_*' \
        -all_load "$src" \
        -o "$reloc"
    xcrun strip -S -x "$reloc"
    xcrun libtool -static -D -no_warning_for_no_symbols -o "$dst" "$reloc"
    rm -f "$reloc"

    # Fail fast if any non-UniFFI Rust runtime symbol leaked globally (e.g. _rust_eh_personality).
    local leaked
    leaked="$(nm -gU "$dst" | awk '$2 ~ /^[A-Z]$/ {print $3}' | grep -Ev '^(_uniffi_bitchat_core_|_ffi_bitchat_core_)' || true)"
    if [[ -n "$leaked" ]]; then
        echo "ERROR: non-FFI global symbol(s) leaked in ${dst}:" >&2
        echo "$leaked" | head -n 20 >&2
        exit 1
    fi
}

strip_and_normalize \
    "$ROOT_DIR/target/aarch64-apple-ios/release/libbitchat_core.a" \
    "$WORK_DIR/ios-device/libbitchat_core.a" \
    arm64 ios 17.0 "$IOS_SDK_VER"

strip_and_normalize \
    "$ROOT_DIR/target/aarch64-apple-ios-sim/release/libbitchat_core.a" \
    "$WORK_DIR/ios-sim/libbitchat_core_arm64.a" \
    arm64 ios-simulator 17.0 "$IOSSIM_SDK_VER"
strip_and_normalize \
    "$ROOT_DIR/target/x86_64-apple-ios/release/libbitchat_core.a" \
    "$WORK_DIR/ios-sim/libbitchat_core_x86_64.a" \
    x86_64 ios-simulator 17.0 "$IOSSIM_SDK_VER"
lipo -create \
    "$WORK_DIR/ios-sim/libbitchat_core_arm64.a" \
    "$WORK_DIR/ios-sim/libbitchat_core_x86_64.a" \
    -output "$WORK_DIR/ios-sim/libbitchat_core.raw.a"
xcrun libtool -static -D -no_warning_for_no_symbols \
    -o "$WORK_DIR/ios-sim/libbitchat_core.a" \
    "$WORK_DIR/ios-sim/libbitchat_core.raw.a"
rm -f "$WORK_DIR/ios-sim/libbitchat_core.raw.a"

strip_and_normalize \
    "$ROOT_DIR/target/aarch64-apple-darwin/release/libbitchat_core.a" \
    "$WORK_DIR/macos/libbitchat_core_arm64.a" \
    arm64 macos 14.0 "$MACOS_SDK_VER"
strip_and_normalize \
    "$ROOT_DIR/target/x86_64-apple-darwin/release/libbitchat_core.a" \
    "$WORK_DIR/macos/libbitchat_core_x86_64.a" \
    x86_64 macos 14.0 "$MACOS_SDK_VER"
lipo -create \
    "$WORK_DIR/macos/libbitchat_core_arm64.a" \
    "$WORK_DIR/macos/libbitchat_core_x86_64.a" \
    -output "$WORK_DIR/macos/libbitchat_core.raw.a"
xcrun libtool -static -D -no_warning_for_no_symbols \
    -o "$WORK_DIR/macos/libbitchat_core.a" \
    "$WORK_DIR/macos/libbitchat_core.raw.a"
rm -f "$WORK_DIR/macos/libbitchat_core.raw.a"

DIST_DIR="$ROOT_DIR/dist/apple"
PKG_DIR="$DIST_DIR/BitChatCore"
XCFRAMEWORK="$PKG_DIR/Frameworks/BitChatCoreFFI.xcframework"
rm -rf "$DIST_DIR"
mkdir -p "$PKG_DIR/Frameworks" "$PKG_DIR/Sources/BitChatCore"

xcodebuild -create-xcframework \
    -library "$WORK_DIR/ios-device/libbitchat_core.a" \
    -headers "$CHECK_SWIFT_HEADERS" \
    -library "$WORK_DIR/ios-sim/libbitchat_core.a" \
    -headers "$CHECK_SWIFT_HEADERS" \
    -library "$WORK_DIR/macos/libbitchat_core.a" \
    -headers "$CHECK_SWIFT_HEADERS" \
    -output "$XCFRAMEWORK"

cp "$ROOT_DIR/bindings/swift/Package.swift" "$PKG_DIR/Package.swift"
cp "$CHECK_SWIFT_DIR/BitChatCore.swift" "$PKG_DIR/Sources/BitChatCore/BitChatCore.swift"

GIT_COMMIT="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
GIT_DIRTY="$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
CORE_VER="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT_DIR/Cargo.toml" | head -n 1)"
CARGO_LOCK_SHA="$(shasum -a 256 "$ROOT_DIR/Cargo.lock" | awk '{print $1}')"
XCODE_VER="$(xcodebuild -version | tr '\n' ' ' | sed 's/ *$//')"

python3 - "$DIST_DIR/PROVENANCE.json" \
    "$CORE_VER" "$GIT_COMMIT" "$GIT_DIRTY" "$CARGO_LOCK_SHA" \
    "$(rustc --version)" "$(cargo --version)" "$XCODE_VER" "$SOURCE_DATE_EPOCH" <<'PY'
import json, sys
out_path, ver, commit, dirty, lock_sha, rustc, cargo_v, xcode, epoch = sys.argv[1:]
doc = {
    "artifact": "bitchat-core-apple",
    "version": ver,
    "git_commit": commit,
    "git_dirty_files": int(dirty),
    "cargo_lock_sha256": lock_sha,
    "source_date_epoch": int(epoch),
    "toolchain": {
        "rustc": rustc,
        "cargo": cargo_v,
        "xcode": xcode,
    },
    "targets": [
        "aarch64-apple-ios",
        "aarch64-apple-ios-sim",
        "x86_64-apple-ios",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
    ],
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, sort_keys=True)
    f.write("\n")
PY

echo "==> Writing dist/apple/SHA256SUMS..."
(
    cd "$DIST_DIR"
    find BitChatCore PROVENANCE.json -type f -print0 \
        | sort -z \
        | xargs -0 shasum -a 256 \
        > SHA256SUMS
)

"$ROOT_DIR/scripts/verify-artifacts.sh" apple

echo "==> Creating tarball dist/bitchat-core-apple.tar.gz..."
COPYFILE_DISABLE=1 tar -C "$ROOT_DIR/dist" -czf "$ROOT_DIR/dist/bitchat-core-apple.tar.gz" apple

shasum -a 256 "$ROOT_DIR/dist/bitchat-core-apple.tar.gz"
cat "$DIST_DIR/SHA256SUMS"
