#!/usr/bin/env bash
set -euo pipefail

DIST_DIR="${1:-dist}"
mkdir -p "$DIST_DIR"

echo "=========================================================="
echo " Arkhe OS — Universal Images & Executables Builder"
echo "=========================================================="

echo "[1/6] Building release workspace binaries..."
cargo build --release -p arkhe-os-core -p arkhe-ai-mcp -p arkhe-cli-tui -p arkhe-iso -p arkhe-image-builder

echo "[2/6] Copying executable binaries to $DIST_DIR..."
cp target/release/arkhe-os "$DIST_DIR/"
cp target/release/arkhe-mcp "$DIST_DIR/"
cp target/release/arkhe-tui "$DIST_DIR/"
cp target/release/arkhe-iso "$DIST_DIR/"
cp target/release/arkhe-image-builder "$DIST_DIR/"

echo "[3/6] Building bootable ISO image..."
bash scripts/build-iso.sh "$DIST_DIR/arkhe-os.iso"

echo "[4/6] Building virtual machine disk images (QCOW2, RAW, OVA)..."
bash scripts/build-qcow2.sh "$DIST_DIR/arkhe-os.qcow2"
bash scripts/build-raw.sh "$DIST_DIR/arkhe-os.raw"
bash scripts/build-ova.sh "$DIST_DIR/arkhe-os.ova"

echo "[5/6] Generating Release Manifest artifacts..."
bash scripts/generate-release-manifest.sh "$DIST_DIR"

echo "[6/6] Build complete. Generated images and executables in $DIST_DIR:"
ls -lh "$DIST_DIR"
