#!/usr/bin/env bash
# Builds the 4-ABI Android JNI bundle inside the pinned Docker container
# (`packaging/android/Dockerfile`) and verifies all alignment, host-path, and SHA-256 checks.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# shellcheck disable=SC1091
source "$ROOT_DIR/packaging/android/TOOLCHAIN.env"

if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: Docker is required to build the pinned Android container." >&2
    exit 1
fi

IMAGE_NAME="bitchat-core-android-builder:${RUST_VERSION}"

mkdir -p "$ROOT_DIR/.reproducible-build/cargo-home"

echo "==> Building pinned Android container image (${IMAGE_NAME})..."
docker build \
    --platform linux/amd64 \
    --file "$ROOT_DIR/packaging/android/Dockerfile" \
    --tag "$IMAGE_NAME" \
    "$ROOT_DIR"

echo "==> Running reproducible Android build inside container..."
docker run \
    --rm \
    --platform linux/amd64 \
    --user "$(id -u):$(id -g)" \
    --env CARGO_HOME=/workspace/.reproducible-build/cargo-home \
    --env HOME=/workspace/.reproducible-build \
    --env SOURCE_DATE_EPOCH="$NATIVE_SOURCE_DATE_EPOCH" \
    --volume "$ROOT_DIR:/workspace" \
    "$IMAGE_NAME"

echo "==> Re-verifying Android artifacts on host..."
"$ROOT_DIR/scripts/verify-artifacts.sh" android
