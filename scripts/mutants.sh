#!/usr/bin/env bash
# Runs cargo-mutants across one or all 4 core protocol crates, excluding #[cfg(kani)] harnesses.
#
# Usage:
#   ./scripts/mutants.sh                  # all 4 core crates
#   ./scripts/mutants.sh bitchat-crypto   # single crate
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v cargo-mutants >/dev/null 2>&1; then
    echo "ERROR: cargo-mutants is not installed." >&2
    echo "Install with: cargo install --locked cargo-mutants" >&2
    exit 1
fi

JOBS="${JOBS:-4}"
TIMEOUT="${TIMEOUT:-30}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/target/mutants}"

if [ "$#" -gt 0 ]; then
    PKGS=()
    for pkg in "$@"; do
        PKGS+=(-p "$pkg")
    done
else
    PKGS=(-p bitchat-crypto -p bitchat-nostr -p bitchat-protocol -p bitchat-wire)
fi

rm -rf "$OUT_DIR"
echo "==> Running cargo-mutants (${PKGS[*]}, jobs=${JOBS}, timeout=${TIMEOUT}s)..."
cargo mutants \
    "${PKGS[@]}" \
    --exclude '**/kani_proofs.rs' \
    -j "$JOBS" \
    --timeout "$TIMEOUT" \
    --no-shuffle \
    --output "$OUT_DIR"
