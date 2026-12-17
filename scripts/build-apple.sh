#!/usr/bin/env bash
# Reproducible Apple XCFramework build for vendoring into bitchat-ios/localPackages/BitChatCore.
# Mirrors bitchat-ios/localPackages/Arti/build-ios.sh provenance conventions.
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "build-apple.sh must run on macOS with Xcode installed." >&2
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

export RUSTFLAGS="--remap-path-prefix=${ROOT_DIR}=/bitchat-core --remap-path-prefix=${HOME}=/home"
export CARGO_INCREMENTAL=0

for target in "${TARGETS[@]}"; do
    echo "==> Building bitchat-ffi for $target..."
    cargo build --release -p bitchat-ffi --target "$target"
done

"$ROOT_DIR/scripts/generate-bindings.sh"

WORK_DIR="$ROOT_DIR/target/xcframework-staging"
rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/ios-device" "$WORK_DIR/ios-sim" "$WORK_DIR/macos"

# Normalize static archive metadata deterministically (-D)
xcrun libtool -static -D \
    -o "$WORK_DIR/ios-device/libbitchat_core.a" \
    "$ROOT_DIR/target/aarch64-apple-ios/release/libbitchat_core.a"

lipo -create \
    "$ROOT_DIR/target/aarch64-apple-ios-sim/release/libbitchat_core.a" \
    "$ROOT_DIR/target/x86_64-apple-ios/release/libbitchat_core.a" \
    -output "$WORK_DIR/ios-sim/libbitchat_core.a"

lipo -create \
    "$ROOT_DIR/target/aarch64-apple-darwin/release/libbitchat_core.a" \
    "$ROOT_DIR/target/x86_64-apple-darwin/release/libbitchat_core.a" \
    -output "$WORK_DIR/macos/libbitchat_core.a"

XCFRAMEWORK="$ROOT_DIR/bindings/swift/Frameworks/BitChatCoreFFI.xcframework"
rm -rf "$XCFRAMEWORK"
mkdir -p "$(dirname "$XCFRAMEWORK")"

xcodebuild -create-xcframework \
    -library "$WORK_DIR/ios-device/libbitchat_core.a" \
    -headers "$ROOT_DIR/bindings/swift/Headers" \
    -library "$WORK_DIR/ios-sim/libbitchat_core.a" \
    -headers "$ROOT_DIR/bindings/swift/Headers" \
    -library "$WORK_DIR/macos/libbitchat_core.a" \
    -headers "$ROOT_DIR/bindings/swift/Headers" \
    -output "$XCFRAMEWORK"

echo "==> Recording SHA-256 provenance manifest..."
(
    cd "$ROOT_DIR"
    find bindings/swift/Frameworks/BitChatCoreFFI.xcframework bindings/swift/Sources -type f -print0 \
        | sort -z \
        | xargs -0 shasum -a 256 \
        > bindings/swift/SHA256SUMS
)
cat "$ROOT_DIR/bindings/swift/SHA256SUMS"
