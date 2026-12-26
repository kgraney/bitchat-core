#!/usr/bin/env bash
# Verifies vendored artifact bundles under dist/android or dist/apple:
# - SHA256SUMS integrity
# - PROVENANCE.json schema
# - Zero host-specific paths leaked into compiled binaries
# - Android: all 4 ABIs, strict 16 KiB ELF LOAD alignment on 64-bit ABIs, size budget
# - Apple: all 3 XCFramework slices + headers + modulemap + SwiftPM sources
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLATFORM="${1:-}"

if [[ "$PLATFORM" != "android" && "$PLATFORM" != "apple" ]]; then
    echo "Usage: $0 <android|apple>" >&2
    exit 1
fi

DIST_DIR="$ROOT_DIR/dist/${PLATFORM}"
if [[ ! -d "$DIST_DIR" ]]; then
    echo "ERROR: missing artifact directory: $DIST_DIR" >&2
    exit 1
fi

check_sha256sums() {
    local dir="$1"
    echo "==> Verifying SHA256SUMS in $dir..."
    (
        cd "$dir"
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum -c SHA256SUMS >/dev/null
        else
            shasum -a 256 -c SHA256SUMS >/dev/null
        fi
    )
    echo "    OK: all SHA-256 checksums match."
}

check_provenance() {
    local prov="$1"
    python3 - "$prov" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    doc = json.load(f)
for key in ("artifact", "version", "git_commit", "cargo_lock_sha256", "toolchain"):
    assert key in doc and doc[key], f"missing required provenance field: {key}"
print(f"    OK: PROVENANCE.json valid ({doc['artifact']} v{doc['version']} @ {doc['git_commit'][:12]})")
PY
}

check_no_host_paths() {
    local bin="$1"
    if ! command -v strings >/dev/null 2>&1; then
        echo "WARNING: 'strings' not installed; skipping host-path leak check for $bin" >&2
        return 0
    fi
    if strings "$bin" | grep -Eq '/Users/|/home/|[A-Za-z]:\\Users\\'; then
        echo "ERROR: host-specific path leaked into binary: $bin" >&2
        strings "$bin" | grep -E '/Users/|/home/|[A-Za-z]:\\Users\\' | head -n 5 >&2
        exit 1
    fi
}

check_sha256sums "$DIST_DIR"
check_provenance "$DIST_DIR/PROVENANCE.json"

if [[ "$PLATFORM" == "android" ]]; then
    ABIS=(arm64-v8a armeabi-v7a x86_64 x86)
    MAX_BYTES=$((10 * 1024 * 1024))
    READELF="$(command -v llvm-readelf || command -v readelf || true)"

    if [[ ! -f "$DIST_DIR/src/main/kotlin/com/bitchat/core/bitchat_core.kt" ]]; then
        echo "ERROR: missing Kotlin binding in $DIST_DIR/src/main/kotlin/com/bitchat/core/bitchat_core.kt" >&2
        exit 1
    fi

    for abi in "${ABIS[@]}"; do
        so="$DIST_DIR/jniLibs/${abi}/libbitchat_core.so"
        if [[ ! -f "$so" ]]; then
            echo "ERROR: missing Android library for ABI ${abi}: $so" >&2
            exit 1
        fi
        bytes="$(stat -c%s "$so" 2>/dev/null || stat -f%z "$so")"
        if [[ "$bytes" -gt "$MAX_BYTES" ]]; then
            echo "ERROR: $so exceeds 10 MiB budget (${bytes} bytes)" >&2
            exit 1
        fi
        check_no_host_paths "$so"
        echo "    OK: ${abi}/libbitchat_core.so (${bytes} bytes, no host paths)"
    done

    if [[ -z "$READELF" ]]; then
        echo "ERROR: readelf or llvm-readelf is required to verify 16 KiB ELF alignment." >&2
        exit 1
    fi

    for abi in arm64-v8a x86_64; do
        so="$DIST_DIR/jniLibs/${abi}/libbitchat_core.so"
        python3 - "$READELF" "$so" <<'PY'
import subprocess, sys
readelf, so = sys.argv[1], sys.argv[2]
out = subprocess.check_output([readelf, "-lW", so], text=True)
loads = [line.strip() for line in out.splitlines() if line.strip().startswith("LOAD")]
assert loads, f"no ELF LOAD segments found in {so}"
for line in loads:
    align_tok = line.split()[-1]
    align = int(align_tok, 16) if align_tok.startswith("0x") else int(align_tok)
    assert align >= 0x4000, f"ELF LOAD segment in {so} has alignment {hex(align)} < 0x4000 (16 KiB): {line}"
print(f"    OK: {so} ({len(loads)} LOAD segments all >= 16 KiB aligned)")
PY
    done

    echo "==> ANDROID ARTIFACT VERIFICATION PASSED!"
else
    PKG="$DIST_DIR/BitChatCore"
    XCF="$PKG/Frameworks/BitChatCoreFFI.xcframework"
    for required in \
        "$PKG/Package.swift" \
        "$PKG/Sources/BitChatCore/BitChatCore.swift" \
        "$XCF/Info.plist" \
        "$XCF/ios-arm64/libbitchat_core.a" \
        "$XCF/ios-arm64/Headers/BitChatCoreFFI.h" \
        "$XCF/ios-arm64/Headers/module.modulemap" \
        "$XCF/ios-arm64_x86_64-simulator/libbitchat_core.a" \
        "$XCF/macos-arm64_x86_64/libbitchat_core.a"; do
        if [[ ! -f "$required" ]]; then
            echo "ERROR: missing required Apple artifact file: $required" >&2
            exit 1
        fi
    done

    for lib in \
        "$XCF/ios-arm64/libbitchat_core.a" \
        "$XCF/ios-arm64_x86_64-simulator/libbitchat_core.a" \
        "$XCF/macos-arm64_x86_64/libbitchat_core.a"; do
        check_no_host_paths "$lib"
        if [[ "$(uname -s)" == "Darwin" ]] && command -v nm >/dev/null 2>&1; then
            leaked="$(nm -gU "$lib" | awk '$2 ~ /^[A-Z]$/ {print $3}' | grep -Ev '^(_uniffi_bitchat_core_|_ffi_bitchat_core_)' || true)"
            if [[ -n "$leaked" ]]; then
                echo "ERROR: non-FFI global symbol(s) leaked in ${lib}:" >&2
                echo "$leaked" | head -n 20 >&2
                exit 1
            fi
        fi
        bytes="$(stat -f%z "$lib" 2>/dev/null || stat -c%s "$lib")"
        echo "    OK: ${lib#$XCF/} (${bytes} bytes, no host paths)"
    done

    echo "==> APPLE ARTIFACT VERIFICATION PASSED!"
fi
