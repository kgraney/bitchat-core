#!/usr/bin/env bash
# Exhaustively model-checks all BitChat TLA+ protocol specifications under `formal/tla/`
# using pinned `tla2tools.jar` v1.8.0 (SHA-256 verified) on standard JVM.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TLA_VERSION="v1.8.0"
TLA_URL="https://github.com/tlaplus/tlaplus/releases/download/${TLA_VERSION}/tla2tools.jar"
TLA_SHA256="b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7"
TOOLS_DIR="$ROOT_DIR/target/formal-tools"
JAR_PATH="$TOOLS_DIR/tla2tools.jar"
METADIR="$ROOT_DIR/target/tlc-states"

if ! command -v java >/dev/null 2>&1; then
    echo "ERROR: java is required to run TLC model checking." >&2
    exit 1
fi

mkdir -p "$TOOLS_DIR" "$METADIR"

if [ ! -f "$JAR_PATH" ]; then
    echo "==> Downloading tla2tools.jar (${TLA_VERSION})..."
    curl -fsSL --retry 3 "$TLA_URL" -o "$JAR_PATH"
fi

ACTUAL_SHA="$(sha256sum "$JAR_PATH" | awk '{print $1}')"
if [ "$ACTUAL_SHA" != "$TLA_SHA256" ]; then
    echo "ERROR: tla2tools.jar SHA-256 mismatch!" >&2
    echo "  expected: $TLA_SHA256" >&2
    echo "  actual:   $ACTUAL_SHA" >&2
    exit 1
fi

SPECS=(
    "SourceRouting"
    "RequestSyncRSR"
    "MessageRouter"
    "NoiseSessionLifecycle"
    "GroupEpochSafety"
    "CarrierBridgeSafety"
)

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "### TLA+ / TLC Exhaustive Model Checking"
        echo "| Specification | Distinct States | States Generated | Result |"
        echo "|---|---:|---:|---|"
    } >> "$GITHUB_STEP_SUMMARY"
fi

for spec in "${SPECS[@]}"; do
    TLA_FILE="$ROOT_DIR/formal/tla/${spec}.tla"
    CFG_FILE="$ROOT_DIR/formal/tla/${spec}.cfg"
    echo "==> [TLC] Checking ${spec}.tla..."
    OUT="$(java -XX:+UseParallelGC -cp "$JAR_PATH" tlc2.TLC \
        -deadlock \
        -workers auto \
        -metadir "$METADIR/${spec}" \
        -config "$CFG_FILE" \
        "$TLA_FILE" 2>&1)" || {
            printf '%s\n' "$OUT" >&2
            exit 1
        }
    SUMMARY_LINE="$(printf '%s\n' "$OUT" | grep -E 'states generated' | tail -n 1 || true)"
    echo "    OK: ${SUMMARY_LINE}"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        GEN="$(printf '%s\n' "$SUMMARY_LINE" | awk '{print $1}')"
        DIST="$(printf '%s\n' "$SUMMARY_LINE" | awk '{print $4}')"
        echo "| \`${spec}.tla\` | ${DIST:-n/a} | ${GEN:-n/a} | PASS |" >> "$GITHUB_STEP_SUMMARY"
    fi
done

echo "==> ALL TLA+ MODELS VERIFIED WITH ZERO INVARIANT VIOLATIONS!"
