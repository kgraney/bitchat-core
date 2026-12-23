#!/usr/bin/env bash
# Runs the complete isolated test suite for bitchat-core:
# 1. Rust unit, golden-vector, exhaustive negative/fuzz, and multi-node E2E tests
# 2. Swift + Kotlin UniFFI binding generation & golden-snapshot diff test
# 3. Real C-ABI FFI end-to-end test via UniFFI-generated Python bindings
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/3] Running Rust workspace tests (unit + golden vectors + negative/fuzz + E2E)..."
cargo test --workspace

echo "==> [2/3] Generating Swift & Kotlin UniFFI bindings & verifying golden snapshots..."
python3 "$ROOT_DIR/tests/test_golden_bindings.py"

echo "==> [3/3] Running standalone foreign-language FFI E2E test..."
case "$(uname -s)" in
    Darwin) LIB_EXT="dylib" ;;
    Linux)  LIB_EXT="so" ;;
    *)      echo "Unsupported OS: $(uname -s)" >&2; exit 1 ;;
esac

LIB_PATH="$ROOT_DIR/target/debug/libbitchat_core.${LIB_EXT}"
PY_OUT="$ROOT_DIR/target/uniffi-python"
mkdir -p "$PY_OUT"

cargo run -p uniffi-bindgen -- generate \
    --library "$LIB_PATH" \
    --config "$ROOT_DIR/crates/bitchat-ffi/uniffi.toml" \
    --language python \
    --out-dir "$PY_OUT"

cp "$LIB_PATH" "$PY_OUT/"
python3 "$ROOT_DIR/tests/e2e_ffi_python.py"

echo "==> ALL TESTS PASSED!"
