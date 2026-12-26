#!/usr/bin/env bash
# Reproducible Android JNI artifact builder for vendoring into bitchat-android.
# Produces:
#   dist/android/jniLibs/{arm64-v8a,armeabi-v7a,x86_64,x86}/libbitchat_core.so
#   dist/android/src/main/kotlin/com/bitchat/core/bitchat_core.kt
#   dist/android/PROVENANCE.json
#   dist/android/SHA256SUMS
#   dist/bitchat-core-android.tar.gz
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# shellcheck disable=SC1091
source "$ROOT_DIR/packaging/android/TOOLCHAIN.env"

if ! command -v cargo-ndk >/dev/null 2>&1; then
    echo "ERROR: cargo-ndk is required. Run ./scripts/rebuild-android-in-container.sh or install cargo-ndk ${CARGO_NDK_VERSION}." >&2
    exit 1
fi

ACTUAL_RUSTC="$(rustc --version | awk '{print $2}')"
if [[ "${ALLOW_UNPINNED_TOOLCHAIN:-0}" != "1" && "$ACTUAL_RUSTC" != "$RUST_VERSION" ]]; then
    echo "ERROR: expected rustc ${RUST_VERSION}, found ${ACTUAL_RUSTC}." >&2
    echo "Use ./scripts/rebuild-android-in-container.sh or set ALLOW_UNPINNED_TOOLCHAIN=1 to override." >&2
    exit 1
fi

export TZ=UTC
export LC_ALL=C.UTF-8
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$NATIVE_SOURCE_DATE_EPOCH}"
export CARGO_INCREMENTAL=0

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"

# Strip host paths and GNU build-id for bit-for-bit reproducibility, enforce 16 KiB ELF page
# alignment, and enable Android packed dynamic relocations (API 23+) + lld identical code
# folding on Android JNI cdylibs to keep all 4 ABIs comfortably under the 10 MiB budget.
# Note: rustc applies the LAST matching --remap-path-prefix rule, so put broader prefixes first.
COMMON_RUSTFLAGS="\
--remap-path-prefix=${HOME}=/userhome \
--remap-path-prefix=${ROOT_DIR}=/bitchat-core \
--remap-path-prefix=${CARGO_HOME_DIR}=/cargo \
--remap-path-prefix=${RUSTUP_HOME_DIR}=/rustup \
--remap-path-prefix=/usr/local/cargo=/cargo \
--remap-path-prefix=/usr/local/rustup=/rustup \
-C force-unwind-tables=no \
-C link-arg=-Wl,-z,max-page-size=16384 \
-C link-arg=-Wl,--build-id=none"
ANDROID_RUSTFLAGS="${COMMON_RUSTFLAGS} -C link-arg=-Wl,--pack-dyn-relocs=android -C link-arg=-Wl,--icf=all"

DIST_DIR="$ROOT_DIR/dist/android"
JNI_OUT="$DIST_DIR/jniLibs"
KT_OUT="$DIST_DIR/src/main/kotlin/com/bitchat/core"
rm -rf "$DIST_DIR"
mkdir -p "$JNI_OUT" "$KT_OUT"

echo "==> Building libbitchat_core.so (platform API ${ANDROID_PLATFORM}) for 4 ABIs..."
RUSTFLAGS="$ANDROID_RUSTFLAGS" cargo ndk \
    -t arm64-v8a \
    -t armeabi-v7a \
    -t x86_64 \
    -t x86 \
    --platform "$ANDROID_PLATFORM" \
    -o "$JNI_OUT" \
    build --locked --release -p bitchat-ffi

echo "==> Verifying generated Kotlin bindings match golden snapshot..."
CHECK_KT_DIR="$ROOT_DIR/target/uniffi-android-check"
rm -rf "$CHECK_KT_DIR"
mkdir -p "$CHECK_KT_DIR"
RUSTFLAGS="$COMMON_RUSTFLAGS" cargo build --locked -p bitchat-ffi
cargo run --locked -p uniffi-bindgen -- generate \
    --library "$ROOT_DIR/target/debug/libbitchat_core.so" \
    --language kotlin \
    --out-dir "$CHECK_KT_DIR"
python3 "$ROOT_DIR/scripts/patch-kotlin-bindings.py" "$CHECK_KT_DIR/com/bitchat/core/bitchat_core.kt"

diff -u \
    "$ROOT_DIR/tests/golden_bindings/android/bitchat_core.kt" \
    "$CHECK_KT_DIR/com/bitchat/core/bitchat_core.kt"
cp "$CHECK_KT_DIR/com/bitchat/core/bitchat_core.kt" \
    "$KT_OUT/bitchat_core.kt"

GIT_COMMIT="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
GIT_DIRTY="$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
CORE_VER="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT_DIR/Cargo.toml" | head -n 1)"
CARGO_LOCK_SHA="$(sha256sum "$ROOT_DIR/Cargo.lock" | awk '{print $1}')"

python3 - "$DIST_DIR/PROVENANCE.json" \
    "$CORE_VER" "$GIT_COMMIT" "$GIT_DIRTY" "$CARGO_LOCK_SHA" \
    "$ACTUAL_RUSTC" "$(cargo --version)" "$(cargo ndk --version)" \
    "$ANDROID_NDK_VERSION" "$ANDROID_PLATFORM" "$SOURCE_DATE_EPOCH" <<'PY'
import json, sys
out_path, ver, commit, dirty, lock_sha, rustc, cargo_v, ndk_cli, ndk_ver, api, epoch = sys.argv[1:]
doc = {
    "artifact": "bitchat-core-android",
    "version": ver,
    "git_commit": commit,
    "git_dirty_files": int(dirty),
    "cargo_lock_sha256": lock_sha,
    "source_date_epoch": int(epoch),
    "toolchain": {
        "rustc": rustc,
        "cargo": cargo_v,
        "cargo_ndk": ndk_cli,
        "android_ndk": ndk_ver,
        "android_api_level": int(api),
    },
    "abis": ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"],
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, sort_keys=True)
    f.write("\n")
PY

echo "==> Writing dist/android/SHA256SUMS..."
(
    cd "$DIST_DIR"
    find jniLibs src PROVENANCE.json -type f -print0 \
        | sort -z \
        | xargs -0 sha256sum \
        > SHA256SUMS
)

"$ROOT_DIR/scripts/verify-artifacts.sh" android

echo "==> Creating deterministic tarball dist/bitchat-core-android.tar.gz..."
tar \
    --sort=name \
    --mtime="@${SOURCE_DATE_EPOCH}" \
    --owner=0 --group=0 --numeric-owner \
    -C "$ROOT_DIR/dist" \
    -cf - android \
    | gzip -n -9 > "$ROOT_DIR/dist/bitchat-core-android.tar.gz"

sha256sum "$ROOT_DIR/dist/bitchat-core-android.tar.gz"
cat "$DIST_DIR/SHA256SUMS"
