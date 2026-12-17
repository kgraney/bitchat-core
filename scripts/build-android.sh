#!/usr/bin/env bash
# Reproducible Android JNI build for vendoring into bitchat-android/app/src/main/jniLibs.
# Mirrors bitchat-android/tools/arti-build/build-arti.sh conventions (4 ABIs + 16 KiB ELF alignment).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v cargo-ndk >/dev/null 2>&1; then
    echo "cargo-ndk is required (install via 'cargo install cargo-ndk' or run inside the Android build container)." >&2
    exit 1
fi

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1764460800}"
export CARGO_INCREMENTAL=0
export RUSTFLAGS="--remap-path-prefix=${ROOT_DIR}=/bitchat-core --remap-path-prefix=${HOME}=/home -C link-arg=-Wl,-z,max-page-size=16384"

JNI_OUT="$ROOT_DIR/bindings/android/jniLibs"
rm -rf "$JNI_OUT"
mkdir -p "$JNI_OUT"

echo "==> Building libbitchat_core.so for arm64-v8a, armeabi-v7a, x86_64, x86..."
cargo ndk \
    -t arm64-v8a \
    -t armeabi-v7a \
    -t x86_64 \
    -t x86 \
    --platform 26 \
    -o "$JNI_OUT" \
    build --release -p bitchat-ffi

"$ROOT_DIR/scripts/generate-bindings.sh"

# Verify 16 KiB ELF LOAD alignment on 64-bit ABIs if readelf/llvm-readelf is available
READELF="$(command -v llvm-readelf || command -v readelf || true)"
if [[ -n "$READELF" ]]; then
    for abi in arm64-v8a x86_64; do
        so="$JNI_OUT/$abi/libbitchat_core.so"
        echo "==> Checking ELF LOAD alignment for $so..."
        "$READELF" -lW "$so" | grep -E "LOAD" || true
    done
fi

echo "==> Recording SHA-256 provenance manifest..."
(
    cd "$ROOT_DIR"
    find bindings/android/jniLibs bindings/android/src -type f -print0 \
        | sort -z \
        | xargs -0 sha256sum \
        > bindings/android/SHA256SUMS
)
cat "$ROOT_DIR/bindings/android/SHA256SUMS"
