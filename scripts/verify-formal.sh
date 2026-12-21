#!/usr/bin/env bash
# Runs the complete 3-layer formal verification suite for bitchat-core locally:
#   Layer 3: Proptest spec-to-code refinement & differential oracles
#   Layer 2: TLA+ / TLC exhaustive distributed protocol model checking
#   Layer 1: Kani CBMC bounded model checking directly on Rust code
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PROPTEST_CASES="${PROPTEST_CASES:-500}"

echo "==> [Layer 3/3] Running proptest refinement & differential oracles (PROPTEST_CASES=${PROPTEST_CASES})..."
PROPTEST_CASES="$PROPTEST_CASES" cargo test --workspace --test 'formal_*'
PROPTEST_CASES="$PROPTEST_CASES" cargo test -p bitchat-crypto --lib replay_oracle_tests

echo "==> [Layer 2/3] Running TLA+ / TLC exhaustive protocol model checking..."
"$ROOT_DIR/scripts/verify-tla.sh"

echo "==> [Layer 1/3] Running Kani CBMC bounded model checking..."
"$ROOT_DIR/scripts/verify-kani.sh"

echo "==> ALL 3 FORMAL VERIFICATION LAYERS PASSED!"
