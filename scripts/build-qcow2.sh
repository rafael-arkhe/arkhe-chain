#!/usr/bin/env bash
set -euo pipefail

OUTPUT="${1:-dist/arkhe-os.qcow2}"
mkdir -p "$(dirname "$OUTPUT")"

echo "Building Arkhe OS QEMU QCOW2 image..."
cargo run -p arkhe-image-builder -- build qcow2 "$OUTPUT"
echo "Arkhe OS QCOW2 image created at $OUTPUT"
