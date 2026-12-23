#!/usr/bin/env bash
# Generates Swift and Kotlin UniFFI bindings on the fly under bindings/ (gitignored).
# Run `python3 tests/test_golden_bindings.py` to verify generated outputs match
# the checked-in golden snapshots in tests/golden_bindings/.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Building host bitchat_core cdylib for UniFFI metadata extraction..."
cargo build -p bitchat-ffi

case "$(uname -s)" in
    Darwin) LIB_EXT="dylib" ;;
    Linux)  LIB_EXT="so" ;;
    *)      echo "Unsupported OS: $(uname -s)" >&2; exit 1 ;;
esac

LIB_PATH="$ROOT_DIR/target/debug/libbitchat_core.${LIB_EXT}"
SWIFT_OUT="$ROOT_DIR/bindings/swift/Sources/BitChatCore"
SWIFT_HEADERS="$ROOT_DIR/bindings/swift/Headers"
KOTLIN_OUT="$ROOT_DIR/bindings/android/src/main/kotlin"

mkdir -p "$SWIFT_OUT" "$SWIFT_HEADERS" "$KOTLIN_OUT"

echo "==> Generating Swift bindings..."
cargo run -p uniffi-bindgen -- generate \
    --library "$LIB_PATH" \
    --config "$ROOT_DIR/crates/bitchat-ffi/uniffi.toml" \
    --language swift \
    --out-dir "$ROOT_DIR/target/uniffi-swift"

cp "$ROOT_DIR/target/uniffi-swift/BitChatCore.swift" "$SWIFT_OUT/BitChatCore.swift"
cp "$ROOT_DIR/target/uniffi-swift/BitChatCoreFFI.h" "$SWIFT_HEADERS/BitChatCoreFFI.h"
cp "$ROOT_DIR/target/uniffi-swift/BitChatCoreFFI.modulemap" "$SWIFT_HEADERS/module.modulemap"

echo "==> Generating Kotlin bindings..."
cargo run -p uniffi-bindgen -- generate \
    --library "$LIB_PATH" \
    --config "$ROOT_DIR/crates/bitchat-ffi/uniffi.toml" \
    --language kotlin \
    --out-dir "$KOTLIN_OUT"

echo "==> Bindings generated:"
echo "  Swift:     $SWIFT_OUT/BitChatCore.swift"
echo "  C Hdr:     $SWIFT_HEADERS/BitChatCoreFFI.h"
echo "  Modulemap: $SWIFT_HEADERS/module.modulemap"
echo "  Kotlin:    $KOTLIN_OUT/com/bitchat/core/bitchat_core.kt"
