#!/usr/bin/env bash
# Runs LLVM source-based code coverage across the 4 core protocol crates
# (`bitchat-wire`, `bitchat-nostr`, `bitchat-crypto`, `bitchat-protocol`) and
# enforces the minimum line-coverage threshold (default: 85%).
#
# Uses `cargo-llvm-cov` if installed; otherwise falls back to rustc's built-in
# `-C instrument-coverage` with `llvm-tools-preview`.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MIN_LINES="${MIN_LINES:-85}"

if command -v cargo-llvm-cov >/dev/null 2>&1; then
    echo "==> Running coverage via cargo-llvm-cov (minimum line coverage: ${MIN_LINES}%)..."
    cargo llvm-cov --no-report \
        --package bitchat-wire \
        --package bitchat-nostr \
        --package bitchat-crypto \
        --package bitchat-protocol \
        --all-targets
    cargo llvm-cov report --lcov --output-path target/lcov.info
    cargo llvm-cov report --summary-only --fail-under-lines "$MIN_LINES"
    echo "==> LCOV written to target/lcov.info"
    exit 0
fi

HOST_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"
LLVM_BIN="$(rustc --print sysroot)/lib/rustlib/${HOST_TRIPLE}/bin"

if [ ! -x "$LLVM_BIN/llvm-profdata" ] || [ ! -x "$LLVM_BIN/llvm-cov" ]; then
    echo "ERROR: neither cargo-llvm-cov nor rustup llvm-tools-preview is installed." >&2
    echo "Install with: rustup component add llvm-tools-preview" >&2
    exit 1
fi

echo "==> Running coverage via rustc -C instrument-coverage (minimum line coverage: ${MIN_LINES}%)..."
rm -rf target/cov
mkdir -p target/cov
find target/cov-build/debug/deps -maxdepth 1 -type f -executable -delete 2>/dev/null || true

RUSTFLAGS="-C instrument-coverage" \
LLVM_PROFILE_FILE="$ROOT_DIR/target/cov/cov-%p-%m.profraw" \
cargo test \
    --target-dir target/cov-build \
    -p bitchat-wire \
    -p bitchat-nostr \
    -p bitchat-crypto \
    -p bitchat-protocol \
    --tests \
    --no-fail-fast

"$LLVM_BIN/llvm-profdata" merge -sparse target/cov/*.profraw -o target/cov/merged.profdata

OBJECT_ARGS=()
while IFS= read -r bin; do
    OBJECT_ARGS+=(-object "$bin")
done < <(
    find target/cov-build/debug/deps -maxdepth 1 -type f -executable \
        ! -name '*.so' ! -name '*.dylib' ! -name '*.d' ! -name 'build-script-*' \
        \( -name 'bitchat_*' -o -name 'golden_*' -o -name 'exhaustive_*' -o -name 'e2e_*' \
           -o -name 'nostr_*' -o -name 'noise_*' -o -name 'protocol_*' -o -name 'formal_*' \)
)

"$LLVM_BIN/llvm-cov" export \
    --format=lcov \
    --instr-profile=target/cov/merged.profdata \
    "${OBJECT_ARGS[@]}" \
    --ignore-filename-regex='(/.cargo|/rustc/|/tests/|/target/)' \
    > target/lcov.info

REPORT="$("$LLVM_BIN/llvm-cov" report \
    --use-color=0 \
    --instr-profile=target/cov/merged.profdata \
    "${OBJECT_ARGS[@]}" \
    --ignore-filename-regex='(/.cargo|/rustc/|/tests/|/target/)' \
    --summary-only)"

printf '%s\n' "$REPORT"
echo "==> LCOV written to target/lcov.info"

LINE_COV="$(printf '%s\n' "$REPORT" | awk '/^TOTAL/ { gsub(/%/, "", $10); print $10 }')"
python3 - "$LINE_COV" "$MIN_LINES" <<'PY'
import sys
actual = float(sys.argv[1])
minimum = float(sys.argv[2])
if actual < minimum:
    print(f"ERROR: line coverage {actual:.2f}% is below threshold {minimum:.2f}%", file=sys.stderr)
    sys.exit(1)
print(f"OK: line coverage {actual:.2f}% >= {minimum:.2f}% threshold")
PY
