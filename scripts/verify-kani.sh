#!/usr/bin/env bash
# Runs Layer 1 Kani bounded model-checking proofs across all 4 core crates:
# `bitchat-wire`, `bitchat-crypto`, `bitchat-nostr`, and `bitchat-protocol`.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v cargo-kani >/dev/null 2>&1; then
    echo "ERROR: cargo-kani is not installed." >&2
    echo "Install it once with:" >&2
    echo "  cargo install --locked kani-verifier && cargo kani setup" >&2
    exit 1
fi

CRATES=(
    "bitchat-wire"
    "bitchat-crypto"
    "bitchat-nostr"
    "bitchat-protocol"
)

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "### Kani Bounded Model Checking (CBMC)"
        echo "| Crate | Result |"
        echo "|---|---|"
    } >> "$GITHUB_STEP_SUMMARY"
fi

for crate in "${CRATES[@]}"; do
    echo "==> [Kani] Verifying ${crate}..."
    cargo kani -p "$crate" -j 4 --output-format=terse --solver cadical
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        echo "| \`${crate}\` | PASS |" >> "$GITHUB_STEP_SUMMARY"
    fi
done

echo "==> ALL KANI PROOFS VERIFIED!"
