#!/usr/bin/env bash
# Enforces bitchat-core architectural invariants:
# - Pure Rust synchronous core (no Tokio/async-std/smol runtime in bitchat-ffi)
# - No C secp256k1/OpenSSL native deps (prevents symbol collisions with iOS BitSecp256k1)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Inspecting dependency tree for bitchat-ffi..."
TREE="$(cargo tree -p bitchat-ffi --edges normal --prefix none)"

FORBIDDEN_CRATES=(
    "tokio"
    "async-std"
    "smol"
    "secp256k1-sys"
    "openssl-sys"
)

FAILED=0
for crate in "${FORBIDDEN_CRATES[@]}"; do
    if printf '%s\n' "$TREE" | grep -Eq "^${crate} "; then
        echo "ERROR: forbidden dependency '${crate}' found in bitchat-ffi dependency graph!" >&2
        FAILED=1
    fi
done

if [ "$FAILED" -ne 0 ]; then
    exit 1
fi

echo "==> Architectural invariants verified (pure Rust, zero async runtime, zero C crypto conflicts)."
