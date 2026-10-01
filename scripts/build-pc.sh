#!/usr/bin/env bash
set -euo pipefail

echo "=========================================="
echo " Arkhe OS — PC Cross-Platform Build Script"
echo "=========================================="

BUILD_MODE="${1:-release}"
TARGET="${2:-native}"

echo "[1/3] Checking environment..."
cargo --version

if [ "$TARGET" = "native" ]; then
    echo "[2/3] Building native binaries ($BUILD_MODE)..."
    if [ "$BUILD_MODE" = "release" ]; then
        cargo build --release --workspace
    else
        cargo build --workspace
    fi
else
    echo "[2/3] Cross-compiling for target: $TARGET ($BUILD_MODE)..."
    if [ "$BUILD_MODE" = "release" ]; then
        cargo build --release --target "$TARGET" --workspace
    else
        cargo build --target "$TARGET" --workspace
    fi
fi

echo "[3/3] Build completed successfully."
echo "Artifacts located in target/${TARGET}/release/ or target/release/"
